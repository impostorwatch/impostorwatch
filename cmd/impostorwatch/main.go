// Command impostorwatch finds packages whose names imitate official Stellar
// packages.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"time"

	"github.com/impostorwatch/impostorwatch/internal/judge"
	"github.com/impostorwatch/impostorwatch/internal/names"
	"github.com/impostorwatch/impostorwatch/internal/npm"
	"github.com/impostorwatch/impostorwatch/internal/osv"
	"github.com/impostorwatch/impostorwatch/internal/report"
	"github.com/impostorwatch/impostorwatch/internal/sample"
	"github.com/impostorwatch/impostorwatch/internal/scan"
)

const usage = `impostorwatch finds packages that imitate official Stellar packages.

Usage:
  impostorwatch scan  [--sample] [--json]          check every lookalike name
  impostorwatch check [--sample] [--json] <name>   check one package
  impostorwatch names                              list the names that a scan checks

Flags go before the package name.
  --sample  use saved data instead of the network
  --json    print JSON

Exit codes:
  0  finished, nothing known to be malicious
  1  at least one package is listed as malware
  2  wrong usage, or a check could not be completed
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { fmt.Fprint(stderr, usage) }
	useSample := flags.Bool("sample", false, "use saved data")
	asJSON := flags.Bool("json", false, "print JSON")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}

	official, err := names.LoadOfficial()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client := &http.Client{Timeout: 30 * time.Second}
	s := scan.Scanner{
		Official:   official,
		Registry:   npm.Client{HTTP: client},
		Advisories: osv.Client{HTTP: client},
	}
	if *useSample {
		s.Registry, s.Advisories = sample.Source{}, sample.Source{}
	}

	var findings []judge.Finding
	switch {
	case command == "names" && flags.NArg() == 0:
		for _, c := range names.Generate(official) {
			fmt.Fprintf(stdout, "%s\t%s\t%s\n", c.Name, c.Like, c.Rule)
		}
		return 0
	case command == "scan" && flags.NArg() == 0:
		var checked int
		findings, checked = s.All(ctx)
		// Progress goes to stderr so that --json output stays clean.
		fmt.Fprintf(stderr, "Checked %d lookalike names, %d to report.\n", checked, len(findings))
	case command == "check" && flags.NArg() == 1:
		findings = []judge.Finding{s.One(ctx, flags.Arg(0))}
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}

	print := report.Text
	if *asJSON {
		print = report.JSON
	}
	if err := print(stdout, findings); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return exitCode(findings)
}

// exitCode lets a CI job stop a build. Malware outranks a failed check.
func exitCode(findings []judge.Finding) int {
	code := 0
	for _, f := range findings {
		switch f.Verdict {
		case judge.KnownMalicious:
			return 1
		case judge.Unknown:
			code = 2
		}
	}
	return code
}
