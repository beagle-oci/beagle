# Security Policy

## Supported versions

Security fixes are made for the latest release. Please update to the newest
version before reporting an issue.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report vulnerabilities privately via
[GitHub Security Advisories](https://github.com/beagle-oci/beagle/security/advisories/new).
Include the beagle version (`beagle --version`), the registry type you were
using and steps to reproduce.

You will get a first response within a few days. Once a fix is available, it
is released and the advisory is published, crediting the reporter unless you
prefer otherwise.

## Scope

beagle is a read-only client: it never writes to a registry, and writes
local files only when the user saves something. Relevant issues include, for
example:

- leaking registry credentials (logs, screen, clipboard, requests to other hosts)
- following redirects or links from a registry or vendor API to unexpected hosts
- crashes or excessive resource use caused by malicious registry responses
- names from a registry that make a save write outside the chosen file, or
  saved content that was not checked against its digest
- problems in the release artifacts or the install script

## Known vulnerabilities in dependencies

govulncheck checks beagle's code for known vulnerabilities in the Go modules
it uses and in the Go standard library, on every change, weekly and before
every release, which is built with the latest patch release of Go.
Dependabot keeps modules and GitHub Actions up to date. You can run the
check yourself with `make vulncheck`.

## Verifying releases

Release archives come with SBOMs, a keyless cosign signature of
`checksums.txt` and SLSA build provenance. See
[Verifying releases](README.md#verifying-releases) in the README.
