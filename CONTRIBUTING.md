# Contributing to beagle

Thanks for your interest in beagle! Bug reports, ideas and pull requests are
all welcome.

## Where to go

- **Questions and ideas:** [Discussions](https://github.com/beagle-oci/beagle/discussions)
- **Bugs and concrete feature requests:** [Issues](https://github.com/beagle-oci/beagle/issues/new/choose)
- **Security problems:** privately, see [SECURITY.md](SECURITY.md)

A good bug report names the beagle version (`beagle --version`), your OS and
terminal, the registry (product and version, e.g. Harbor 2.13, GHCR, Zot,
Artifactory) and the keys you pressed. Never paste credentials or tokens, and
leave out private hostnames and image contents if they matter to you.

## Getting started

You need Go 1.27 or newer and `make`.

```sh
git clone https://github.com/beagle-oci/beagle.git
cd beagle
make build         # bin/beagle
make test          # unit and UI tests, no network needed
```

To try your changes without a real registry, start a local one with demo
content: signed images, SBOMs, attestations, scan reports, VEX documents and
Helm charts.

```sh
make registry      # terminal 1: in-memory registry on localhost:5050
make seed          # terminal 2: push the demo content
make run-demo      # open demo/app with the demo contexts (try :ctx)
```

The [Development](README.md#development) section of the README explains the
demo content, and [CLAUDE.md](CLAUDE.md) describes the code layout and
conventions. It is written for both humans and AI assistants.

## Guidelines

- **Read-only.** beagle never changes a registry. Operations that write
  (push, delete, tag) need a discussion first and will live behind an
  explicit read-write mode. Local files are written only when the user saves
  something (`p`).
- **Many registries.** Build on the OCI distribution spec, degrade gracefully
  when a registry lacks an API (catalog, referrers), and keep vendor APIs
  such as Harbor's optional.
- **No secrets on screen.** Never log or display credentials.
- **TUI first.** New features go into the TUI as a view, a key or a `:`
  command. `beagle ls`, `pull` and `verify` stay small helpers for scripts;
  please discuss new subcommands first.
- **k9s-style UI.** Keep it keyboard-driven and close to k9s conventions:
  `:` commands, `/` filter, `esc` back.
- **Tests.** New behavior comes with tests. UI tests in `internal/ui` drive
  the app with key presses against an in-memory registry; follow the existing
  ones. `make cover` shows the coverage per package.
- **Checks.** Run `make lint test` before pushing (and `make golangci` if you
  have golangci-lint v2); CI runs `go vet`, `gofmt`, golangci-lint, the tests
  and govulncheck (`make vulncheck`) on every pull request.
- **English** in code, comments, docs and commit messages. Commit subjects in
  imperative mood, at most about 72 characters, e.g.
  `Add referrer tree for index platforms`.
- **One topic per pull request.** For larger changes, open an issue or a
  discussion first so we can agree on the approach before you invest time.

## License

beagle is licensed under the [Apache License 2.0](LICENSE). Contributions you
submit are licensed under the same terms.
