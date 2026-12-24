package scan

import (
	"context"
	"errors"
	"testing"

	"github.com/impostorwatch/impostorwatch/internal/judge"
	"github.com/impostorwatch/impostorwatch/internal/names"
	"github.com/impostorwatch/impostorwatch/internal/npm"
)

type fake struct {
	packages map[string]*npm.Package
	malware  map[string][]string
	npmErr   error
	osvErr   error
}

func (f fake) Lookup(_ context.Context, name string) (*npm.Package, error) {
	return f.packages[name], f.npmErr
}

func (f fake) Malicious(_ context.Context, _, name string) ([]string, error) {
	return f.malware[name], f.osvErr
}

func scanner(f fake) Scanner {
	return Scanner{Registry: f, Advisories: f, Official: []names.Official{{Name: "stellar-sdk"}}}
}

func TestAllReportsOnlyPublishedNamesInOrder(t *testing.T) {
	got, checked := scanner(fake{
		packages: map[string]*npm.Package{"stelar-sdk": {}, "js-stellar-sdk": {}},
		malware:  map[string][]string{"stelar-sdk": {"MAL-1"}},
	}).All(context.Background())
	if checked < 30 || len(got) != 2 {
		t.Fatalf("checked %d, got %+v", checked, got)
	}
	if got[0].Name != "js-stellar-sdk" || got[0].Verdict != judge.LooksSimilar {
		t.Errorf("first = %+v", got[0])
	}
	if got[1].Name != "stelar-sdk" || got[1].Verdict != judge.KnownMalicious {
		t.Errorf("second = %+v", got[1])
	}
}

func TestOne(t *testing.T) {
	s := scanner(fake{packages: map[string]*npm.Package{"react": {}, "stellar-sdk": {}}})
	for name, want := range map[string]judge.Verdict{
		"react":       judge.Ordinary,
		"stellar-sdk": judge.Official,
		"stelar-sdk":  judge.NotPublished,
	} {
		if got := s.One(context.Background(), name); got.Verdict != want {
			t.Errorf("%s = %q, want %q", name, got.Verdict, want)
		}
	}
}

func TestFailedChecksAreReported(t *testing.T) {
	down := errors.New("down")
	for name, f := range map[string]fake{
		"npm": {npmErr: down},
		"osv": {packages: map[string]*npm.Package{"stelar-sdk": {}}, osvErr: down},
	} {
		if got := scanner(f).One(context.Background(), "stelar-sdk"); got.Verdict != judge.Unknown {
			t.Errorf("%s down: verdict = %q", name, got.Verdict)
		}
	}
	got := scanner(fake{npmErr: down, malware: map[string][]string{"stelar-sdk": {"MAL-1"}}}).One(context.Background(), "stelar-sdk")
	if got.Verdict != judge.KnownMalicious {
		t.Errorf("malware hidden by a registry failure: %+v", got)
	}
}
