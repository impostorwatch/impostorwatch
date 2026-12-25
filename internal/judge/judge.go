// Package judge turns evidence into a verdict. It is the only place that
// decides what the tool says about somebody else's package.
package judge

import (
	"fmt"
	"strings"

	"github.com/impostorwatch/impostorwatch/internal/names"
	"github.com/impostorwatch/impostorwatch/internal/npm"
)

// Verdict is what the tool is prepared to say about a package.
type Verdict string

const (
	// Official: the package is on the official list.
	Official Verdict = "official"
	// KnownMalicious: a public security database lists it as malware.
	KnownMalicious Verdict = "known malicious"
	// LooksSimilar: the name could be mistaken for an official one. This is
	// about the name only and says nothing about the author's intent.
	LooksSimilar Verdict = "looks similar"
	// Ordinary: no rule matched. This is not a safety guarantee.
	Ordinary Verdict = "ordinary"
	// NotPublished: nobody can install a package under this name today.
	NotPublished Verdict = "not published"
	// Unknown: a check failed, so no honest answer is possible.
	Unknown Verdict = "unknown"
)

// Evidence is everything gathered about one name. Err is the first check that
// failed.
type Evidence struct {
	Name       string
	Official   bool
	Candidate  *names.Candidate
	Package    *npm.Package
	Advisories []string
	Err        error
}

// Finding is a verdict with the reasons behind it.
type Finding struct {
	Name    string           `json:"name"`
	Verdict Verdict          `json:"verdict"`
	Match   *names.Candidate `json:"match,omitempty"`
	Reasons []string         `json:"reasons,omitempty"`
}

// Judge applies the rules in order of certainty. A malware listing counts even
// if another check failed, but a failed check can never produce a calm answer.
func Judge(e Evidence) Finding {
	f := Finding{Name: e.Name, Match: e.Candidate, Reasons: reasons(e)}
	switch {
	case len(e.Advisories) > 0:
		// Comes before Official: an official package can be taken over.
		f.Verdict = KnownMalicious
	case e.Err != nil:
		f.Verdict = Unknown
	case e.Official:
		f.Verdict = Official
	case e.Package == nil:
		f.Verdict = NotPublished
	case e.Candidate != nil:
		f.Verdict = LooksSimilar
	default:
		f.Verdict = Ordinary
	}
	return f
}

func reasons(e Evidence) []string {
	var out []string
	if len(e.Advisories) > 0 {
		out = append(out, "listed as malware by OSV: "+strings.Join(e.Advisories, ", "))
	}
	if e.Err != nil {
		out = append(out, "a check failed: "+e.Err.Error())
	}
	if e.Candidate != nil {
		out = append(out, fmt.Sprintf("name resembles %s (%s)", e.Candidate.Like, e.Candidate.Rule))
	}
	if p := e.Package; p != nil {
		if !p.Created.IsZero() {
			out = append(out, "first published "+p.Created.Format("2006-01-02"))
		}
		if p.Removed {
			out = append(out, "npm has replaced it with a security placeholder")
		}
		if p.UnprovenPlaceholder {
			out = append(out, "its version is named like a security placeholder, but nothing proves that npm put it there")
		}
		if len(p.InstallScripts) > 0 {
			out = append(out, "runs code during install: "+strings.Join(p.InstallScripts, ", "))
		}
	}
	return out
}
