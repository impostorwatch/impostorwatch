// Package report prints findings for people or for other programs.
package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/impostorwatch/impostorwatch/internal/judge"
)

// Text prints findings for a person.
func Text(w io.Writer, findings []judge.Finding) error {
	for _, f := range findings {
		if _, err := fmt.Fprintf(w, "%s: %s\n", f.Name, f.Verdict); err != nil {
			return err
		}
		for _, r := range f.Reasons {
			if _, err := fmt.Fprintf(w, "  - %s\n", r); err != nil {
				return err
			}
		}
	}
	return nil
}

// JSON prints findings for another program. An empty result is [], not null.
func JSON(w io.Writer, findings []judge.Finding) error {
	if findings == nil {
		findings = []judge.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}
