package names

import "testing"

func find(cs []Candidate, name string) (Candidate, bool) {
	for _, c := range cs {
		if c.Name == name {
			return c, true
		}
	}
	return Candidate{}, false
}

func TestGenerateRules(t *testing.T) {
	got := Generate([]Official{{Name: "stellar-sdk"}})
	tests := []struct {
		name string
		rule Rule
	}{
		{"stelar-sdk", RuleMissingLetter}, // the name used in the real 2026 attack
		{"stellarr-sdk", RuleDoubledLetter},
		{"stlelar-sdk", RuleSwappedLetters},
		{"stellarsdk", RuleMissingLetter}, // also a separator change; first rule wins
		{"stellar_sdk", RuleSeparator},
		{"stellar-sdk-js", RuleAddedWord},
		{"js-stellar-sdk", RuleAddedWord},
	}
	for _, tt := range tests {
		c, ok := find(got, tt.name)
		if !ok {
			t.Errorf("%q was not generated", tt.name)
			continue
		}
		if c.Rule != tt.rule || c.Like != "stellar-sdk" {
			t.Errorf("%q = %+v, want rule %q", tt.name, c, tt.rule)
		}
	}
}

func TestGenerateDropsScope(t *testing.T) {
	got := Generate([]Official{{Name: "@creit.tech/stellar-wallets-kit"}})
	if c, ok := find(got, "stellar-wallets-kit"); !ok || c.Rule != RuleDroppedScope {
		t.Errorf("unscoped name = %+v, found %v", c, ok)
	}
	if _, ok := find(got, "stellar-wallet-kit"); !ok {
		t.Error("missing-letter variant of a scoped package was not generated")
	}
}

// One official package can look like another. It must never be accused.
func TestGenerateNeverReturnsOfficialNames(t *testing.T) {
	official, err := LoadOfficial()
	if err != nil {
		t.Fatal(err)
	}
	got := Generate(official)
	for _, o := range official {
		if c, ok := find(got, o.Name); ok {
			t.Errorf("official package reported as a lookalike: %+v", c)
		}
	}
	seen := map[string]bool{}
	for _, c := range got {
		if seen[c.Name] {
			t.Errorf("duplicate candidate %q", c.Name)
		}
		seen[c.Name] = true
		if !valid(c.Name) {
			t.Errorf("invalid candidate %q", c.Name)
		}
	}
}

func TestOfficialListHasSources(t *testing.T) {
	official, err := LoadOfficial()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range official {
		if o.Source == "" {
			t.Errorf("%s has no source link", o.Name)
		}
	}
}

// Found by the first live scan: "design-system" matched five unrelated packages.
func TestGenerateSkipsGenericNames(t *testing.T) {
	if got := Generate([]Official{{Name: "@stellar/design-system", Generic: true}}); len(got) != 0 {
		t.Errorf("generic name produced %d lookalikes", len(got))
	}
}
