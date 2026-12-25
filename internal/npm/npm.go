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
	// UnprovenPlaceholder is true when the version is named like such a
	// placeholder, but nothing shows that it comes from npm.
	UnprovenPlaceholder bool `json:"unproven_placeholder,omitempty"`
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
		Name        string                     `json:"name"`
		DistTags    map[string]string          `json:"dist-tags"`
		Time        map[string]json.RawMessage `json:"time"`
		Maintainers json.RawMessage            `json:"maintainers"`
		// The fields of a version are kept by their exact names. They include
		// whatever the author wrote in package.json, and Go would otherwise
		// take "Scripts" for "scripts" and let the author replace a real field.
		Versions map[string]map[string]json.RawMessage `json:"versions"`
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
	if strings.HasSuffix(p.Latest, "-security") {
		p.Removed = byNPM(doc.Versions[p.Latest]["_npmUser"]) && onlyNPM(doc.Maintainers)
		p.UnprovenPlaceholder = !p.Removed
	}

	found := map[string]bool{}
	for number, v := range doc.Versions {
		raw, ok := v["scripts"]
		if !ok {
			continue
		}
		var scripts map[string]json.RawMessage
		if err := json.Unmarshal(raw, &scripts); err != nil {
			return nil, fmt.Errorf("read npm document: scripts of version %s: %w", number, err)
		}
		for _, hook := range []string{"preinstall", "install", "postinstall"} {
			if _, ok := scripts[hook]; ok {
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

// npmAccount is the account that npm itself uses for its placeholders.
//
// A version number, a description and a repository are written by the author, so
// all of them can be copied. A user name on npm belongs to one account. The
// registry names the account that published a version, and lists the accounts
// that control the package. Both must be npm's. One alone is not enough: npm
// can take over a package whose last version somebody else published.
//
// Some old placeholders were published by npm's employees under their own
// names. We do not list those people, because they can leave npm and keep the
// account. Such a placeholder is reported as unproven.
const npmAccount = "npm"

func byNPM(raw json.RawMessage) bool {
	var user map[string]json.RawMessage
	if json.Unmarshal(raw, &user) != nil {
		return false // no answer, or one in an unknown shape, proves nothing
	}
	var name string
	return json.Unmarshal(user["name"], &name) == nil && name == npmAccount
}

func onlyNPM(raw json.RawMessage) bool {
	var users []json.RawMessage
	return json.Unmarshal(raw, &users) == nil && len(users) == 1 && byNPM(users[0])
}
