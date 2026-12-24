package npm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func server(t *testing.T, status int, body string, wantPath string) Client {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wantPath != "" && r.URL.EscapedPath() != wantPath {
			t.Errorf("path = %s, want %s", r.URL.EscapedPath(), wantPath)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return Client{URL: s.URL}
}

func TestLookupFound(t *testing.T) {
	c := server(t, 200, `{"name":"@a/b","dist-tags":{"latest":"1.1.0"},
		"time":{"created":"2026-01-07T10:00:00.000Z"},
		"versions":{"1.0.0":{"scripts":{"postinstall":"x","test":"y"}},"1.1.0":{}}}`, "/@a%2Fb")
	p, err := c.Lookup(context.Background(), "@a/b")
	if err != nil {
		t.Fatal(err)
	}
	if p.Latest != "1.1.0" || p.Created.Year() != 2026 || p.Removed {
		t.Errorf("got %+v", p)
	}
	// A script in an old version still counts: someone may have installed it.
	if len(p.InstallScripts) != 1 || p.InstallScripts[0] != "postinstall" {
		t.Errorf("install scripts = %v", p.InstallScripts)
	}
}

func TestLookupNothingPublished(t *testing.T) {
	for name, c := range map[string]Client{
		"404":         server(t, 404, `{"error":"Not found"}`, ""),
		"unpublished": server(t, 200, `{"name":"x","time":{"created":"2022-09-22T12:46:46Z","unpublished":{"name":"y"}}}`, ""),
	} {
		p, err := c.Lookup(context.Background(), "x")
		if p != nil || err != nil {
			t.Errorf("%s: got %+v, %v", name, p, err)
		}
	}
}

// A registry failure must never look like "nothing is published".
func TestLookupFailuresAreErrors(t *testing.T) {
	for name, c := range map[string]Client{
		"rate limit": server(t, 429, "", ""),
		"outage":     server(t, 503, "", ""),
		"bad json":   server(t, 200, "<html>", ""),
	} {
		if _, err := c.Lookup(context.Background(), "x"); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestDecodeSecurityPlaceholder(t *testing.T) {
	p, err := Decode(strings.NewReader(`{"name":"x","dist-tags":{"latest":"0.0.1-security"},"versions":{"0.0.1-security":{}}}`))
	if err != nil || !p.Removed {
		t.Errorf("got %+v, %v", p, err)
	}
}
