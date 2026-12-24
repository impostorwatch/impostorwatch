package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/impostorwatch/impostorwatch/internal/judge"
)

func exec(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestSampleScanFindsTheRealAttack(t *testing.T) {
	code, out, _ := exec("scan", "--sample", "--json")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	var findings []judge.Finding
	if err := json.Unmarshal([]byte(out), &findings); err != nil {
		t.Fatal(err)
	}
	got := map[string]judge.Verdict{}
	for _, f := range findings {
		got[f.Name] = f.Verdict
	}
	if got["stelar-sdk"] != judge.KnownMalicious || got["stellar-wallet-kit"] != judge.LooksSimilar {
		t.Errorf("findings = %v", got)
	}
}

func TestExitCodes(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want int
	}{
		{nil, 2},
		{[]string{"nonsense"}, 2},
		{[]string{"check", "--sample"}, 2},
		{[]string{"check", "--sample", "stelar-sdk"}, 1},
		{[]string{"check", "--sample", "stellar-wallet-kit"}, 0},
		{[]string{"names"}, 0},
	} {
		if code, _, _ := exec(tt.args...); code != tt.want {
			t.Errorf("%v: exit %d, want %d", tt.args, code, tt.want)
		}
	}
}

func TestTextNamesTheEvidence(t *testing.T) {
	_, out, _ := exec("check", "--sample", "stelar-sdk")
	for _, want := range []string{"known malicious", "MAL-2026-19167", "missing letter"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
