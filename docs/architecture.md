# Architecture

`impostorwatch` invents the names an impostor would choose, checks which of them exist, and says what it can prove. This page shows how, for people who want to change it.

## One scan from start to end

```mermaid
sequenceDiagram
    participant C as cmd/impostorwatch
    participant N as names
    participant S as scan
    participant P as npm
    participant O as osv
    participant J as judge
    C->>S: All()
    S->>N: Generate(official list)
    N-->>S: lookalike names
    loop each name, 8 at once
        S->>P: Lookup(name)
        alt nothing is published
            P-->>S: nothing, so the name is dropped
        else published, or the lookup failed
            S->>O: Malicious(name)
            S->>J: Judge(evidence)
        end
    end
    S-->>C: findings in name order
```

## The parts

| Package | Main types and functions | May use the network |
|---|---|---|
| `internal/names` | `LoadOfficial`, `Generate`, `Candidate`, `Rule` | No |
| `internal/npm` | `Client.Lookup`, `Decode`, `Package` | Yes |
| `internal/osv` | `Client.Malicious`, `Decode` | Yes |
| `internal/judge` | `Judge`, `Evidence`, `Finding`, `Verdict` | No |
| `internal/scan` | `Scanner.All`, `Scanner.One` | Only through its interfaces |
| `internal/report` | `Text`, `JSON` | No |

`scan.Registry` and `scan.Advisories` are the seams. The real clients and the offline sample both implement them.

## How a verdict is chosen

`judge.Judge` takes the first line that fits:

1. OSV lists the package as malware: `known malicious`, even for an official package, because an official package can be taken over
2. A check failed: `unknown`
3. It is on the official list: `official`
4. Nothing is published: `not published`
5. The name matches a rule: `looks similar`
6. Otherwise: `ordinary`, which is not a safety guarantee

## When something fails

If npm does not answer, OSV is still asked, because a malware listing matters even when the rest is missing. Without a listing, the verdict is `unknown`. A failed check can never give a calm answer.

Exit codes: `0` nothing known to be malicious, `1` at least one package is listed as malware, `2` wrong usage or a check could not be completed.

## What must stay true

- Only `judge.Judge` decides what the tool says about somebody's package.
- "Looks similar" is about the name. The tool never guesses about the author.
- What an author can write is never proof. A version name, a description and a repository can all be copied, and field names are read exactly as npm writes them.
- No package is ever downloaded or installed, only its public description.
- An official name is never reported as a lookalike of another one.

## Where to change things

| Task | Files |
|---|---|
| Add a way to change a name | `variants` in `internal/names/generate.go`, plus a new `Rule` and a test |
| Add or correct an official package | The official list that `internal/names/official.go` loads |
| Add another package site | A new package next to `internal/npm`. `scan.Ecosystem` and the `Registry` interface are written for npm today, so this needs a small change there too |
| Show a new fact as a reason | `reasons` in `internal/judge/judge.go` |
| Add an output format | `internal/report`, then a flag in `cmd/impostorwatch/main.go` |

## Before you change a rule

The sections "What must stay true" and "When something fails" describe promises to users. If your change breaks one of them, open an issue first so that we can discuss it.
