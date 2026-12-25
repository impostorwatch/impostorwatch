package judge

import (
	"errors"
	"strings"
	"testing"

	"github.com/impostorwatch/impostorwatch/internal/names"
	"github.com/impostorwatch/impostorwatch/internal/npm"
)

func TestJudge(t *testing.T) {
	like := &names.Candidate{Name: "stelar-sdk", Like: "stellar-sdk", Rule: names.RuleMissingLetter}
	scripts := &npm.Package{InstallScripts: []string{"postinstall"}}
	boom := errors.New("registry down")

	tests := []struct {
		name string
		in   Evidence
		want Verdict
	}{
		{"listed as malware", Evidence{Candidate: like, Package: scripts, Advisories: []string{"MAL-1"}}, KnownMalicious},
		{"malware listing survives another failure", Evidence{Advisories: []string{"MAL-1"}, Err: boom}, KnownMalicious},
		{"official package taken over", Evidence{Official: true, Package: scripts, Advisories: []string{"MAL-1"}}, KnownMalicious},
		{"official", Evidence{Official: true, Package: scripts}, Official},
		{"install scripts alone never mean malware", Evidence{Candidate: like, Package: scripts}, LooksSimilar},
		{"install scripts without a similar name", Evidence{Package: scripts}, Ordinary},
		{"nothing published", Evidence{Candidate: like}, NotPublished},
		{"failed check is never calm", Evidence{Package: scripts, Err: boom}, Unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Judge(tt.in); got.Verdict != tt.want {
				t.Errorf("verdict = %q, want %q", got.Verdict, tt.want)
			}
		})
	}
}

// A malware listing counts for a placeholder too, and an unproven one must not
// be described as removed by npm.
func TestPlaceholderReasons(t *testing.T) {
	const removed = "npm has replaced it"
	real := Judge(Evidence{Package: &npm.Package{Removed: true}, Advisories: []string{"MAL-1"}})
	if real.Verdict != KnownMalicious || !strings.Contains(strings.Join(real.Reasons, "\n"), removed) {
		t.Errorf("got %+v", real)
	}
	fake := Judge(Evidence{Package: &npm.Package{UnprovenPlaceholder: true}, Advisories: []string{"MAL-1"}})
	if text := strings.Join(fake.Reasons, "\n"); fake.Verdict != KnownMalicious || strings.Contains(text, removed) || !strings.Contains(text, "nothing proves") {
		t.Errorf("got %+v", fake)
	}
}
