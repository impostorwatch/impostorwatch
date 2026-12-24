// Package osv asks the public OSV database (https://osv.dev) whether a package
// is listed as malicious.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// DefaultURL is the public OSV service. It needs no key.
const DefaultURL = "https://api.osv.dev"

const maxBody = 16 << 20

// Client talks to OSV. The zero value uses the public service.
type Client struct {
	URL  string
	HTTP *http.Client
}

// Malicious returns the IDs of advisories that list the package as malware.
func (c Client) Malicious(ctx context.Context, ecosystem, name string) ([]string, error) {
	base := c.URL
	if base == "" {
		base = DefaultURL
	}
	body, err := json.Marshal(map[string]any{
		"package": map[string]string{"name": name, "ecosystem": ecosystem},
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/query", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	client := c.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("OSV query %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV query %s: service answered %s", name, resp.Status)
	}
	return Decode(io.LimitReader(resp.Body, maxBody))
}

// Decode reads an OSV answer and keeps only malware reports, whose IDs start
// with MAL-. An ordinary bug report must not turn an honest package into an
// accused one.
func Decode(r io.Reader) ([]string, error) {
	var doc struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("read OSV answer: %w", err)
	}
	var ids []string
	for _, v := range doc.Vulns {
		if strings.HasPrefix(v.ID, "MAL-") {
			ids = append(ids, v.ID)
		}
	}
	return ids, nil
}
