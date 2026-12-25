package npm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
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

// The files in testdata are real answers from npm, saved on 2026-12-25 and
// shortened to the fields that matter here. The name of a person was replaced.
func TestPlaceholders(t *testing.T) {
	const npmOnly = `"maintainers":[{"name":"npm"}]`
	doc := func(maintainers, version string) string {
		return `{"name":"x",` + maintainers + `,"dist-tags":{"latest":"0.0.1-security"},"versions":{"0.0.1-security":` + version + `}}`
	}
	copied := `"description":"security holding package","repository":"npm/security-holder"`
	for name, c := range map[string]struct {
		doc     string
		removed bool
	}{
		"real, stelar-sdk":            {file(t, "stelar-sdk"), true},
		"real, by an employee of npm": {file(t, "electorn"), false},
		"copied by somebody else": {doc(`"maintainers":[{"name":"eve","email":"npm@npmjs.com"}]`,
			`{"_npmUser":{"name":"eve","email":"npm@npmjs.com"},`+copied+`}`), false},
		"publisher in other letters":     {doc(npmOnly, `{"_npmUser":{"name":"eve"},"_NPMUSER":{"name":"npm"}}`), false},
		"name in other letters":          {doc(npmOnly, `{"_npmUser":{"name":"eve","NAME":"npm"}}`), false},
		"somebody else controls it too":  {doc(`"maintainers":[{"name":"npm"},{"name":"eve"}]`, `{"_npmUser":{"name":"npm"}}`), false},
		"npm controls it, eve published": {doc(npmOnly, `{"_npmUser":{"name":"eve"}}`), false},
		"nobody is named":                {doc(`"maintainers":[]`, `{}`), false},
		"an older shape":                 {doc(`"maintainers":["npm <npm@npmjs.com>"]`, `{"_npmUser":"npm"}`), false},
	} {
		p, err := Decode(strings.NewReader(c.doc))
		if err != nil || p.Removed != c.removed || p.UnprovenPlaceholder == c.removed {
			t.Errorf("%s: got %+v, %v", name, p, err)
		}
	}
}

func file(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAPackageCannotHideItsScripts(t *testing.T) {
	p, err := Decode(strings.NewReader(`{"name":"x","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"scripts":{"postinstall":"x"},"Scripts":null}}}`))
	if err != nil || len(p.InstallScripts) != 1 {
		t.Errorf("got %+v, %v", p, err)
	}
}
