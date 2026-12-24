// Package names holds the list of official packages and works out which other
// names could be mistaken for them. It never touches the network.
package names

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed data/official.json
var officialJSON []byte

// Official is a package we protect. Source is the public repository that shows
// who publishes it, so every entry can be checked by a reviewer.
type Official struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	// Generic marks a name such as design-system that says nothing about
	// Stellar. Many unrelated packages are named that way, so its lookalikes
	// are not generated: reporting them would accuse people who did nothing.
	Generic bool `json:"generic,omitempty"`
}

// LoadOfficial returns the official packages that ship with the tool.
func LoadOfficial() ([]Official, error) {
	var file struct {
		Packages []Official `json:"packages"`
	}
	if err := json.Unmarshal(officialJSON, &file); err != nil {
		return nil, fmt.Errorf("read official package list: %w", err)
	}
	if len(file.Packages) == 0 {
		return nil, fmt.Errorf("official package list is empty")
	}
	return file.Packages, nil
}
