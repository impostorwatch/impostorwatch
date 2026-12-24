// Package scan connects the parts: names to look up, sources to ask, and the
// judge that decides.
package scan

import (
	"context"
	"sync"

	"github.com/impostorwatch/impostorwatch/internal/judge"
	"github.com/impostorwatch/impostorwatch/internal/names"
	"github.com/impostorwatch/impostorwatch/internal/npm"
)

// Ecosystem is the registry name that OSV uses for npm.
const Ecosystem = "npm"

// Registry finds a package. It returns nil when nothing is published.
type Registry interface {
	Lookup(ctx context.Context, name string) (*npm.Package, error)
}

// Advisories lists malware reports for a package.
type Advisories interface {
	Malicious(ctx context.Context, ecosystem, name string) ([]string, error)
}

// Scanner checks names against a registry and an advisory database.
type Scanner struct {
	Registry   Registry
	Advisories Advisories
	Official   []names.Official
	// Workers is how many names are checked at once. The default of 8 keeps a
	// full scan short without leaning on a free public service.
	Workers int
}

// All checks every generated lookalike and returns the ones worth reporting,
// in name order, plus how many names were checked.
func (s Scanner) All(ctx context.Context) ([]judge.Finding, int) {
	candidates := names.Generate(s.Official)
	findings := make([]judge.Finding, len(candidates))

	workers := s.Workers
	if workers < 1 {
		workers = 8
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range jobs {
				findings[i] = s.check(ctx, candidates[i].Name, &candidates[i])
			}
		})
	}
	for i := range candidates {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	var out []judge.Finding
	for _, f := range findings {
		if f.Verdict != judge.NotPublished {
			out = append(out, f)
		}
	}
	return out, len(candidates)
}

// One checks a single name that a person asked about.
func (s Scanner) One(ctx context.Context, name string) judge.Finding {
	for _, c := range names.Generate(s.Official) {
		if c.Name == name {
			return s.check(ctx, name, &c)
		}
	}
	return s.check(ctx, name, nil)
}

func (s Scanner) check(ctx context.Context, name string, c *names.Candidate) judge.Finding {
	e := judge.Evidence{Name: name, Candidate: c}
	for _, o := range s.Official {
		if o.Name == name {
			e.Official = true
		}
	}

	e.Package, e.Err = s.Registry.Lookup(ctx, name)
	if e.Err == nil && e.Package == nil {
		// Most names end here, which keeps OSV requests to a handful per scan.
		return judge.Judge(e)
	}
	// After a registry failure OSV is still asked: a malware listing is the one
	// answer that matters even when the rest is missing.
	ids, err := s.Advisories.Malicious(ctx, Ecosystem, name)
	e.Advisories = ids
	if e.Err == nil {
		e.Err = err
	}
	return judge.Judge(e)
}
