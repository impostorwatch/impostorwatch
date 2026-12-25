# impostorwatch

**Finds lookalike packages that imitate official Stellar packages, before a developer installs one.**

[![CI](https://github.com/impostorwatch/impostorwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/impostorwatch/impostorwatch/actions/workflows/ci.yml) [![Malware check](https://github.com/impostorwatch/impostorwatch/actions/workflows/malware.yml/badge.svg)](https://github.com/impostorwatch/impostorwatch/actions/workflows/malware.yml) ![Status](https://img.shields.io/badge/status-early%20version-yellow.svg) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> **Status:** the first version works for npm. It checks names on demand from the command line. The results are online at **[impostorwatch.github.io/web](https://impostorwatch.github.io/web/)**, renewed every day. The [alerts](https://github.com/impostorwatch/alerts) are built but not running anywhere. Not published as a release.

## Contents

[Problem](#the-problem) · [Solution](#the-solution) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Verdicts](#what-the-verdicts-mean) · [Structure](#project-structure) · [Roadmap](#roadmap) · [Contributing](#contributing)

## The problem

Developers install Stellar tools by typing a name. One wrong letter can install somebody else's code, and npm lets a package run code during installation.

This has already happened. A package called `stelar-sdk`, with one "l" missing, imitated Stellar's JavaScript SDK and carried malware. Researchers at CYFIRMA counted [about 3,038 downloads over nearly two years](https://www.cyfirma.com/research/new-npm-supply-chain-campaign-identified-a-multi-stage-cryptocurrency-malware-with-more-than-2-7-million-downloads/). It is now listed in the public OSV database as [MAL-2026-19167](https://osv.dev/vulnerability/MAL-2026-19167), and npm has replaced it with an empty placeholder.

A name like that can be predicted. Nobody has to wait for a victim to find it.

## The solution

`impostorwatch` starts from a short list of official packages and works out the names an impostor would choose. It asks npm which of those names exist, asks OSV whether any is known malware, and prints what it found with the reasons.

- **It never installs or downloads a package.** It reads only public descriptions.
- **It does not guess about intent.** "Known malicious" appears only when OSV lists the package.
- **It never hides a failed check.** If npm or OSV does not answer, the result is "unknown", not "fine".

## Who it is for

| Person | Question it answers |
|---|---|
| Developer | Is this the real Stellar package, or a name that looks like it? |
| Maintainer of an official package | Is somebody using a name close to ours? |
| Security team | Which lookalike names exist today, and is any listed as malware? |

## Quick start

You need [Go](https://go.dev/dl/) 1.25 or newer. No account or key is needed.

```bash
git clone https://github.com/impostorwatch/impostorwatch
cd impostorwatch
go run ./cmd/impostorwatch scan --sample
```

`--sample` uses saved answers, so it works offline and always prints the same thing:

```text
Checked 280 lookalike names, 2 to report.
stelar-sdk: known malicious
  - listed as malware by OSV: MAL-2026-19167
  - name resembles @stellar/stellar-sdk (missing letter)
  - first published 2026-11-12
  - npm has replaced it with a security placeholder
stellar-wallet-kit: looks similar
  - name resembles @creit.tech/stellar-wallets-kit (missing letter)
  - first published 2026-01-07
```

The date for `stelar-sdk` belongs to npm's placeholder, not to the original attack. The tool says that npm replaced a package only if npm's own account published the placeholder and is the only one in control, because anybody can copy the version name. `stellar-wallet-kit` is a separate wallet project. Nothing suspicious was found in it, and it is shown because its name is close.

### Commands

| Command | What it does |
|---|---|
| `impostorwatch scan` | Checks every lookalike name against the live services |
| `impostorwatch check <name>` | Checks one package |
| `impostorwatch names` | Lists the names a scan would check |

Add `--sample` for saved data or `--json` for output another program can read. Flags go before the package name.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Finished; nothing is known to be malicious |
| 1 | At least one package is listed as malware |
| 2 | Wrong usage, or a check could not be completed |

## How it works

```mermaid
flowchart LR
    A[Official package list] --> B[names<br/>generate lookalikes]
    B --> C[npm<br/>does it exist?]
    C -->|not published| X[Dropped]
    C -->|published| D[osv<br/>known malware?]
    D --> E[judge<br/>decide the verdict]
    E --> F[report<br/>text or JSON]
```

| Rule | Example for `stellar-sdk` |
|---|---|
| Missing letter | `stelar-sdk` |
| Doubled letter | `stellarr-sdk` |
| Swapped letters | `stlelar-sdk` |
| Changed separator | `stellar_sdk` |
| Added word | `stellar-sdk-js` |
| Dropped scope | `stellar-wallets-kit` for `@creit.tech/stellar-wallets-kit` |

### Decisions and why

- **Generate names instead of searching npm.** Generated names are few (280 today), can be tested without a network, and explain themselves. The cost is that a trick with no rule is missed.
- **Generic names are skipped.** The first live scan flagged unrelated packages because `design-system` is a common name. Such packages are marked `generic` in the official list.
- **Install scripts are shown but never decide a verdict.** Many honest packages use them.
- **Only `MAL-` entries in OSV count as malware.** An ordinary bug report must not turn an honest package into an accused one.

## What the verdicts mean

| Verdict | Meaning |
|---|---|
| official | On our list of official packages |
| known malicious | Listed as malware by OSV |
| looks similar | The name could be confused with an official one. **This is not an accusation.** |
| ordinary | No rule matched. **This is not a promise that it is safe.** |
| not published | Nobody can install a package with this name today |
| unknown | A check failed, so there is no honest answer |

## What works and what does not

| Works now | Not yet |
|---|---|
| Six name rules for npm | Rust, Go and Python packages |
| Checking against OSV | Lookalike characters and neighbouring keys |
| Text and JSON output | Alerts that run by themselves |
| Offline sample data | Noticing when an official package adds an install script |

## Project structure

```text
cmd/impostorwatch/   the command line and exit codes
internal/names/      official list and lookalike rules (no network)
internal/npm/        reads public package details from npm
internal/osv/        asks OSV about known malware
internal/judge/      turns evidence into one verdict
internal/scan/       connects the parts and runs checks side by side
internal/report/     prints text or JSON
internal/sample/     saved answers for offline use and tests
```

The code uses only Go's standard library, so there is no dependency to trust.

[docs/architecture.md](docs/architecture.md) explains how the parts work together, what happens when something fails, and which files to change for common tasks.

## Tests

```bash
go vet ./...
go test -race ./...
```

Tests use saved data and local fake servers. They never contact npm or OSV.

## Roadmap

| Stage | Work |
|---|---|
| 1. Better names | Neighbouring keys, lookalike characters, more word endings |
| 2. More package sites | crates.io, Go modules, PyPI |
| 3. Watch over time | Remember earlier results, scan daily, report only what is new |
| 4. Tell people | [alerts](https://github.com/impostorwatch/alerts) and a [public page](https://github.com/impostorwatch/web) |

## Found a suspicious package?

Report it privately to the package site first: npm has a "Report malware" link on every package page. Do not post an accusation here. If you own a package that we report and think we are wrong, open an issue and we will look at it.

## Similar work

[Airlock](https://github.com/posture-sec/airlock) checks the dependencies of one repository. `impostorwatch` watches the public package site for names that imitate Stellar tools.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. In short: pick an open issue, say you are taking it, keep the pull request to that one issue, and include a test.

We plan to apply to the [Stellar Wave on Drips](https://www.drips.network/wave/stellar), where contributors earn points for finished issues. **This repository is not listed there yet.** Until it is, contributions are welcome but earn no Drips points.

## Security

Please do not open a public issue about a security problem. [SECURITY.md](SECURITY.md) explains what to do.

## Related projects

This is one of six open-source projects that help people check whether the Stellar software they depend on is safe. Each one works alone.

| Project | Problem it looks at |
|---|---|
| [auditmatch](https://github.com/auditmatch/auditmatch) | Audited code that changed after the audit |
| [domainwarden](https://github.com/domainwarden/domainwarden) | Project websites taken over by attackers |
| [forkready](https://github.com/forkready/forkready) | Apps that break when the network upgrades |
| [ledgersentry](https://github.com/ledgersentry/ledgersentry) | Ledger data that no longer adds up |
| [contractcontact](https://github.com/contractcontact/contractcontact) | Contracts with no way to reach their owner |

## License

[Apache License 2.0](LICENSE)
