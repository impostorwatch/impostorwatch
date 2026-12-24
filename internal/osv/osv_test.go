package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeKeepsOnlyMalware(t *testing.T) {
	ids, err := Decode(strings.NewReader(`{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc"},{"id":"MAL-2026-19167"}]}`))
	if err != nil || len(ids) != 1 || ids[0] != "MAL-2026-19167" {
		t.Errorf("got %v, %v", ids, err)
	}
	ids, err = Decode(strings.NewReader(`{}`))
	if err != nil || len(ids) != 0 {
		t.Errorf("empty answer: got %v, %v", ids, err)
	}
}

func TestMaliciousRequest(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Package struct{ Name, Ecosystem string }
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			t.Error(err)
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/query" || q.Package.Name != "x" || q.Package.Ecosystem != "npm" {
			t.Errorf("unexpected request %s %s %+v", r.Method, r.URL.Path, q)
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer s.Close()
	if _, err := (Client{URL: s.URL}).Malicious(context.Background(), "npm", "x"); err != nil {
		t.Fatal(err)
	}
}

func TestMaliciousOutageIsAnError(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer s.Close()
	if _, err := (Client{URL: s.URL}).Malicious(context.Background(), "npm", "x"); err == nil {
		t.Error("expected an error")
	}
}
