package names

import (
	"sort"
	"strings"
)

// Rule says how a lookalike differs from the official name. Reports show it so
// that a person can judge the match for themselves.
type Rule string

const (
	RuleMissingLetter  Rule = "missing letter"
	RuleDoubledLetter  Rule = "doubled letter"
	RuleSwappedLetters Rule = "swapped letters"
	RuleSeparator      Rule = "changed separator"
	RuleAddedWord      Rule = "added word"
	RuleDroppedScope   Rule = "dropped scope"
)

// Candidate is a name that could be mistaken for the official package Like.
type Candidate struct {
	Name string `json:"name"`
	Like string `json:"like"`
	Rule Rule   `json:"rule"`
}

// maxNameLength is npm's limit for a package name.
const maxNameLength = 214

// Generate returns every lookalike of the official packages, sorted by name.
// Official names are never returned, even when one looks like another,
// and generic names produce nothing.
//
// When two rules or two official packages produce the same name, the first one
// wins, so the order of the official list decides which package is reported.
func Generate(official []Official) []Candidate {
	seen := make(map[string]bool, len(official))
	for _, o := range official {
		seen[o.Name] = true
	}

	var out []Candidate
	for _, o := range official {
		if o.Generic {
			continue
		}
		for _, c := range variants(o.Name) {
			if seen[c.Name] || !valid(c.Name) {
				continue
			}
			seen[c.Name] = true
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// variants applies every rule to one official name. A scoped name such as
// @stellar/stellar-sdk is reduced to its last part first: only the owner of a
// scope can publish inside it, so the realistic impostor is an unscoped name.
func variants(official string) []Candidate {
	base := official
	var out []Candidate
	add := func(name string, rule Rule) {
		out = append(out, Candidate{Name: name, Like: official, Rule: rule})
	}

	if i := strings.LastIndex(official, "/"); i >= 0 {
		base = official[i+1:]
		add(base, RuleDroppedScope)
	}

	for i := range len(base) {
		add(base[:i]+base[i+1:], RuleMissingLetter)
	}
	for i := range len(base) {
		add(base[:i+1]+base[i:], RuleDoubledLetter)
	}
	for i := range len(base) - 1 {
		add(base[:i]+string(base[i+1])+string(base[i])+base[i+2:], RuleSwappedLetters)
	}

	for _, sep := range []string{"", "_", "."} {
		add(strings.ReplaceAll(base, "-", sep), RuleSeparator)
	}
	for _, suffix := range []string{"s", "-js", "-v2"} {
		add(base+suffix, RuleAddedWord)
	}
	for _, prefix := range []string{"node-", "js-"} {
		add(prefix+base, RuleAddedWord)
	}
	return out
}

// valid drops names that npm would not accept or that nobody would type.
func valid(name string) bool {
	return name != "" &&
		len(name) <= maxNameLength &&
		!strings.ContainsAny(name[:1], "-._") &&
		!strings.HasSuffix(name, "-") &&
		!strings.Contains(name, "--")
}
