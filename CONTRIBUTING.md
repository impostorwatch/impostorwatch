# Contributing to impostorwatch/impostorwatch

Thank you for helping. You should be able to go from this page to a useful first change without asking anyone for permission or secret keys.

## Set up

You need [Go](https://go.dev/dl/) 1.25 or newer.

```bash
go test -race ./...
go run ./cmd/impostorwatch scan --sample
```

Both work without a key. Run `gofmt -w .` and `go vet ./...` before you push.

### Common first changes

- **Add a name rule:** add it to `variants` in `internal/names/generate.go`, give it a `Rule` name, and add a case to `TestGenerateRules`.
- **Add an official package:** edit `internal/names/data/official.json`. Link the source repository in the pull request and show that its owner publishes the package. Mark it `generic` if its name says nothing about Stellar.

Then read [docs/architecture.md](docs/architecture.md). It shows which files to change for common tasks.

## Pick an issue

1. Choose an open issue that is not assigned and does not depend on an unfinished one.
2. Comment that you want it, with one or two sentences on how you would do it.
3. Wait to be assigned, so that two people do not do the same work.

If there is no issue for your idea, open one before you write code.

## What an issue contains

- the problem, in two or three sentences
- the files or part of the project involved
- what is out of scope
- checks a reviewer can tick off
- the exact test to run
- anything it depends on

If one of these is missing, ask in the issue. That is our mistake, not yours.

## Rules for this project

- Never install, download or run a suspect package, in code or on your own machine.
- Never call a package malware unless a public security database lists it.
- A failed check must become "unknown". It must never look like a clean result.
- Tests must not use the network.
- Do not add a dependency without agreement in the issue first.

## Pull requests

- One issue per pull request. Write `Closes #12` in the description.
- Say what changed, why, and how you tested it.
- Add or update a test. For a bug, the test should fail without your fix.
- Update the README if you changed what the project can do.
- You may use AI tools, but you must understand and be able to explain every line you submit.

A maintainer reviews each pull request and may ask for changes. If you hear nothing for a few days, leave a comment.

By contributing, you agree that your work is released under the [Apache License 2.0](LICENSE).
