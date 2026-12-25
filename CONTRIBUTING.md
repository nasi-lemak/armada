# Contributing

Thank you for helping. Before a large change, open an issue to agree on the approach: Armada keeps a
small footprint on purpose (one server binary, SQLite, no required infrastructure; see
[ADR-1](docs/architecture.md#adr-1-single-binary-sqlite-no-mandatory-infrastructure)).

By contributing, you agree that your contribution is under the licence of the files it changes: the
AGPL 3.0, or Apache 2.0 in the folders with their own `LICENSE` (see [Licence](README.md#licence)).
`pkg/license` and `android/client` must not use code from the rest of the repository. A new
dependency needs a licence that goes with these; `go test ./tools/release` checks it.

## Setting up

You need Go (the version in `go.mod`; newer toolchains are fetched automatically). For the browser
test, Node.js 22; for the Android build, JDK 17 and the Android SDK.

```bash
make vet test   # gofmt, go vet, unit and end-to-end tests
make ci         # everything CI runs (see docs/development.md)
```

## Changes

- **Keep the build green at every commit.** Run `make ci` (or at least `make vet test`) before
  pushing.
- **Tests exercise real behaviour.** End-to-end tests run a real server and agent; prefer them to
  mocks. A security fix comes with a test that fails without it.
- **Don't weaken a test to make it pass.** If a test's expectation is wrong, say why in the commit.
- **Database changes** are new migrations appended in `internal/store/migrations.go`; existing ones
  never change (a test checks their fingerprints). Old releases' data must still open
  (`scripts/ci.sh upgrade`).
- **API and agent compatibility.** Agents in the field update after the server: a new server must
  keep working with older agents (capabilities in the heartbeat say what an agent supports).
- **Docs.** User-facing changes update the matching page in `docs/` and, for features,
  `CHANGELOG.md`. `go test ./docs/` checks links.
- **Style.** `gofmt`; plain, short user-facing messages that say what to do next.

## Reporting security issues

Privately, as described in [SECURITY.md](SECURITY.md).
