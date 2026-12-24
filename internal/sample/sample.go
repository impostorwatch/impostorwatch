// Package sample answers from saved files instead of the network, so that a new
// contributor can run the whole tool offline and always see the same result.
package sample

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"net/url"

	"github.com/impostorwatch/impostorwatch/internal/npm"
	"github.com/impostorwatch/impostorwatch/internal/osv"
)

//go:embed data
var files embed.FS

// Source stands in for both the registry and the advisory database.
type Source struct{}

// Lookup reads data/npm/<name>.json. A missing file means "not published".
func (Source) Lookup(_ context.Context, name string) (*npm.Package, error) {
	f, err := files.Open("data/npm/" + url.PathEscape(name) + ".json")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return npm.Decode(f)
}

// Malicious reads data/osv/<name>.json. A missing file means "no advisory".
func (Source) Malicious(_ context.Context, _, name string) ([]string, error) {
	f, err := files.Open("data/osv/" + url.PathEscape(name) + ".json")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return osv.Decode(f)
}
