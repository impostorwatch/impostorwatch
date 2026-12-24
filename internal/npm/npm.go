// Package npm reads public package details from the npm registry. It only reads
// metadata: it never downloads or installs a package.
package npm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// DefaultURL is the public npm registry.
const DefaultURL = "https://registry.npmjs.org"

// maxBody stops a huge response from filling memory. Real documents for busy
// packages reach several megabytes.
const maxBody = 64 << 20

// Package is the part of the registry's answer that the tool uses.
type Package struct {
	Name    string    `json:"name"`
	Latest  string    `json:"latest"`
	Created time.Time `json:"created"`
	// InstallScripts lists scripts, from any version, that npm runs by itself
	// during an install. Many honest packages have them; they are a reason to
	// look closer, not proof of anything.
	InstallScripts []string `json:"install_scripts,omitempty"`
	// Removed is true when npm took the package down and left a placeholder.
	Removed bool `json:"removed,omitempty"`
}

// Client talks to a registry. The zero value uses the public one.
type Client struct {
	URL  string
	HTTP *http.Client
}

// Lookup returns the package, or nil when nothing is published under the name.
func (c Client) Lookup(ctx context.Context, name string) (*Package, error) {
	base := c.URL
	if base == "" {
		base = DefaultURL
	}
	// PathEscape turns the slash of a scoped name into %2F, as npm expects.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+url.PathEscape(name), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "impostorwatch (+https://github.com/impostorwatch/impostorwatch)")

	client := c.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("npm lookup %s: %w", name, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, nil
	default:
		return nil, fmt.Errorf("npm lookup %s: registry answered %s", name, resp.Status)
	}
	return Decode(io.LimitReader(resp.Body, maxBody))
}

// Decode reads a registry document. It returns nil for a package whose versions
// were all unpublished, because nobody can install it.
func Decode(r io.Reader) (*Package, error) {
	var doc struct {
		Name     string                     `json:"name"`
		DistTags map[string]string          `json:"dist-tags"`
		Time     map[string]json.RawMessage `json:"time"`
		Versions map[string]struct {
			Scripts map[string]any `json:"scripts"`
		} `json:"versions"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("read npm document: %w", err)
	}
	if len(doc.Versions) == 0 {
		return nil, nil
	}

	p := &Package{Name: doc.Name, Latest: doc.DistTags["latest"]}
	if raw, ok := doc.Time["created"]; ok {
		// A missing or odd date is not worth failing a scan for.
		_ = json.Unmarshal(raw, &p.Created)
	}
	p.Removed = strings.HasSuffix(p.Latest, "-security")

	found := map[string]bool{}
	for _, v := range doc.Versions {
		for _, hook := range []string{"preinstall", "install", "postinstall"} {
			if _, ok := v.Scripts[hook]; ok {
				found[hook] = true
			}
		}
	}
	for hook := range found {
		p.InstallScripts = append(p.InstallScripts, hook)
	}
	sort.Strings(p.InstallScripts)
	return p, nil
}
