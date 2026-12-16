# beagle

[![CI](https://github.com/beagle-oci/beagle/actions/workflows/ci.yml/badge.svg)](https://github.com/beagle-oci/beagle/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fbeagle-oci%2Fbeagle%2Fbadges%2Fcoverage.json)](https://github.com/beagle-oci/beagle/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/beagle-oci/beagle)](https://github.com/beagle-oci/beagle/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/beagle-oci/beagle.svg)](https://pkg.go.dev/github.com/beagle-oci/beagle)
[![Go Version](https://img.shields.io/github/go-mod/go-version/beagle-oci/beagle)](go.mod)
[![License](https://img.shields.io/github/license/beagle-oci/beagle)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/beagle-oci/beagle/badge)](https://scorecard.dev/viewer/?uri=github.com/beagle-oci/beagle)

**beagle** is a terminal UI for OCI registries, in the spirit of
[k9s](https://k9scli.io). It lets you browse repositories, tags and
manifests and, above all, see everything that is attached to an image:
signatures, SBOMs, attestations, scan results and VEX documents, whether
they are stored as OCI 1.1 referrers, through the referrers tag fallback or as
legacy cosign tags. It only reads: beagle never pushes, deletes or changes
anything in a registry, and writes local files only when you save something.

![beagle demo: tags with signature status, the referrer tree of an image with cosign and Notation signatures, a Trivy report with VEX statements, a cosign verify command copied, the files and values of a Helm chart, two releases compared](docs/demo.gif)

## Features

- Browse repositories (catalog API), tags and manifests of any OCI registry
- Image indexes with their platform manifests, image manifests with config and layers
- Referrer tree per image, recursive (e.g. the signature of an SBOM) and per platform
- Works with registries that have the referrers API, registries that only support the
  OCI 1.1 tag fallback (`sha256-<hex>`), and legacy cosign tags (`.sig`, `.att`, `.sbom`)
- Classifies artifacts: signatures (cosign/sigstore bundles, Notation), SBOMs (SPDX,
  CycloneDX), attestations (in-toto, SLSA, buildx), vulnerability reports, VEX, Helm charts
- Tag list with supply chain columns on every registry: **SIGNED** (cosign, Notation),
  **ATTACHED** (SBOM, attestation, VEX, scan reports) and the build time (**CREATED**)
- Verifies cosign signatures (keyless or with your public keys, Sigstore bundles and
  legacy `.sig` tags) with [sigstore-go](https://github.com/sigstore/sigstore-go) and
  Notation signatures with your trust policy, and shows who signed and when
- Content viewer: SBOM packages and licenses, SLSA build provenance, vulnerability
  findings and VEX statements as filterable tables, also inside signed attestations;
  VEX documents attached to an image are applied to its scan findings
- Package search: `:find xz-utils@5.6` lists the images in a repository, a Harbor
  project or all projects whose attached SBOMs contain the package
- Helm charts from OCI registries: files, default values with their descriptions,
  dependencies and README, without downloading anything to disk
- Layer file browser: the file system of an image with its layers applied (deleted
  files gone, the layer each file comes from) or what a single layer changes, with
  modes, owners, links and sizes; sort and filter by size to find the largest files;
  text files open in place
- Compare two tags: platforms, layers (with the Dockerfile step that made them), image
  config (env, labels, ports, entrypoint, user), signatures and attachments
- Copy ready-made commands for what you selected: `docker pull`, `helm pull` and
  `helm install`, `cosign verify` with the signer and keys beagle checks,
  `notation verify`, `oras pull` and `oras discover`, `crane manifest`
- Push and pull times (**PUSHED**, **PULLED**) where the registry offers them: Harbor,
  Docker Hub and GHCR; Harbor additionally shows the vulnerability scan summary (**VULNS**)
- Details are loaded only for the tags you look at, so large repositories stay fast
- Raw JSON view with syntax highlighting for manifests and small blobs (configs, SBOMs, …);
  `/` searches it and every text file you open, as in vim: `n` and `N` jump between matches
- Harbor support: browse projects and repositories via the Harbor API (artifact and
  pull counts, public/private, proxy cache projects), no admin rights needed
- GHCR support: browse the packages of a GitHub user or organization (visibility,
  versions, source repository) via GitHub's packages API; GitHub package URLs work too
- Docker Hub support: browse the repositories of a user or organization (pulls, stars,
  description), the Docker Official Images or your own after `docker login`
- Uses your Docker credentials (`docker login`, `oras login`, credential helpers) and
  never shows or logs them; read-only, it never writes to a registry
- k9s-style navigation: `:` commands, `/` filter, breadcrumbs, `esc` to go back
- Save what you look at with `p`: a layer, a manifest, an SBOM, a Helm chart or
  its `values.yaml`, or a single file from an image, checked against its digest
- Save a whole artifact with its signatures, SBOMs and attestations as an OCI
  image layout, with `P` or `beagle pull`, for `oras`, `skopeo` and air-gapped copies
- Script mode: `beagle ls` prints repositories, tags (with signatures and
  attachments) and manifests as a table or JSON; `beagle verify` checks the
  signatures of an artifact for CI, with an exit status like `cosign verify`
- Contexts in a config file like kubeconfig (`:ctx`), with signature policies per
  repository, command aliases and color skins

## Install

With [Homebrew](https://brew.sh) on macOS:

```sh
brew install beagle-oci/tap/beagle
brew upgrade --cask beagle-oci/tap/beagle    # later, to update
```

Use the full name `beagle-oci/tap/beagle` with brew: plain `beagle` is an
unrelated formula in Homebrew's core repository.

With the install script on Linux and macOS (amd64 and arm64):

```sh
curl -fsSL https://raw.githubusercontent.com/beagle-oci/beagle/main/install.sh | sh
```

The script downloads the latest release for your platform, verifies its
SHA-256 checksum and installs `beagle` to `/usr/local/bin` (if writable) or
`~/.local/bin`. Options:

```sh
curl -fsSL .../install.sh | sh -s -- v0.1.0                 # specific version
curl -fsSL .../install.sh | sudo sh                          # system-wide
curl -fsSL .../install.sh | BEAGLE_INSTALL_DIR=~/bin sh      # custom directory
```

Prefer to read the script first? Download it, inspect it, then run `sh install.sh`.
If [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) is
installed, the script also verifies the release signature;
`BEAGLE_REQUIRE_SIGNATURE=1` makes that mandatory.
Archives and checksums are also available on the
[releases page](https://github.com/beagle-oci/beagle/releases).

With Go 1.27 or newer you can also build from source:

```sh
go install github.com/beagle-oci/beagle/cmd/beagle@latest
```

Or from a checkout: `make build` puts the binary into `bin/beagle`.

There are no Windows builds yet.

### Verifying releases

Every release since v0.2.0 is signed and comes with SBOMs:

- `checksums.txt` lists the SHA-256 of all archives and SBOMs and is signed
  keyless with cosign by the release workflow (`checksums.txt.sigstore.json`)
- `beagle_<os>_<arch>.tar.gz.sbom.json` is an SPDX SBOM per archive
- SLSA build provenance is stored as a GitHub attestation

```sh
# 1. Signature of the checksums (identity = this repo's release workflow)
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/beagle-oci/beagle/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt

# 2. The archive matches the signed checksums
sha256sum --ignore-missing -c checksums.txt

# 3. Build provenance (GitHub CLI)
gh attestation verify beagle_linux_amd64.tar.gz --repo beagle-oci/beagle
```

## Try it

No registry of your own at hand? These public images are signed keyless with
Sigstore, and Chainguard's also carry SBOM and SLSA provenance attestations,
for the index and for each platform image. The flags tell beagle whom to
trust, like they do for `cosign verify`:

```sh
# Chainguard's static base image, signed by its GitHub release workflow
beagle --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main \
  cgr.dev/chainguard/static

# Kubernetes release images, signed by the Kubernetes release team
beagle --certificate-oidc-issuer https://accounts.google.com \
  --certificate-identity krel-trust@k8s-releng-prod.iam.gserviceaccount.com \
  registry.k8s.io/kube-apiserver
```

Without the flags beagle still verifies the signatures and shows who made
them; it just does not check that the signer is the one you expect. To just
look around, no flags or login needed: `beagle docker.io/bitnami` lists a
Docker Hub namespace.

In the tag list, `o` sorts by version with the highest first, `/` filters,
`enter` opens a manifest with its signature check, `r` shows everything
attached to a tag and `v` opens an SBOM or attestation from there. `esc` goes
back and `?` lists all keys.

## Usage

```sh
beagle <registry>[/<repository>[:<tag>|@<digest>]]
beagle --context <name> [<repository>[:<tag>|@<digest>]]
beagle                                    # the current-context of the config file

beagle ghcr.io/oras-project/oras          # start in the tag list of a repository
beagle docker.io/library/nginx            # Docker Hub (a hub.docker.com URL works too)
beagle docker.io/bitnami                  # Docker Hub: the repositories of a namespace
beagle ghcr.io/oras-project               # GHCR: the packages of a user or organization
beagle harbor.example.com                 # Harbor: start in the project list
beagle localhost:5050/demo/app:v1.0.0     # open a manifest directly
beagle --context prod library/nginx       # a repository in the registry of a context

beagle ls ghcr.io/oras-project/oras       # print the tag list instead, see below
beagle pull ghcr.io/oras-project/oras:v1.2.0  # save it as an OCI image layout, see below
beagle verify --key cosign.pub localhost:5050/demo/app:v1.0.0  # check its signatures, see below
```

| Flag           | Description                                           |
| -------------- | ----------------------------------------------------- |
| `--plain-http` | Use HTTP instead of HTTPS (default for `localhost`)   |
| `--https`      | Force HTTPS, even for `localhost`                     |
| `--insecure`   | Skip TLS certificate verification                     |
| `--no-harbor`  | Do not use the Harbor API, even on Harbor             |
| `--no-verify`  | Do not verify signatures                              |
| `--sigstore-root <file>` | Verify against this `trusted_root.json` instead of the Sigstore public-good instance |
| `--key <file>` | Verify key-signed signatures with this public key (repeatable), like `cosign verify --key` |
| `--insecure-ignore-tlog` | Accept key-signed signatures that are not in a transparency log |
| `--certificate-identity <id>` / `--certificate-identity-regexp <re>` | Trust keyless signatures only from this signer (email or URI) |
| `--certificate-oidc-issuer <url>` / `--certificate-oidc-issuer-regexp <re>` | ... and only from this OIDC issuer |
| `--notation-config <dir>` | Verify Notation signatures with the trust policy and trust store in this directory (default: notation's own, if it has a trust policy) |
| `--config <file>` | Read contexts, aliases and skin from this file (default `~/.config/beagle/config.yaml`) |
| `--context <name>` | Use this context of the config file             |
| `--version`    | Print the version                                     |

Many registries (Docker Hub, GHCR, …) do not expose the catalog API. In that
case start beagle with a repository or use `:repo <name>`. On Docker Hub and
GHCR beagle lists the repositories of a user or organization (a namespace)
instead, see [Docker Hub](#docker-hub) and [GHCR](#ghcr). A namespace with a
slash after it, like `docker.io/bitnami/`, is always taken as one.

### Saving files

`p` saves what you look at to a file. beagle asks where, suggesting a name,
and writes nothing before you confirm with `enter` (`esc` cancels).

| View | `p` saves |
| ---- | --------- |
| Manifest | The selected layer, config or platform manifest; a Helm chart as `name-version.tgz`, like `helm pull` |
| Files of a layer or image | The selected file (or the file a link points to) |
| Content (`v`) | The selected file of a chart, the `values.yaml` or `README` shown, or the SBOM, attestation or report itself |
| Raw (`y`) | The manifest or blob shown |

The prompt starts with the full path in the directory beagle was started
in, like `~/work/layer2-6abd7574e5f6.tar.gz`, so you see where the file
goes. Keep it, change the name or type a directory (`~/Downloads/`). The
name comes from the title annotation where there is one, otherwise from
the role, the digest and the media type. Names from a registry are reduced
to a plain file name, so they cannot point elsewhere. The message with the
path of the saved file stays for 15 seconds.

What comes from the registry is checked against its digest before it
becomes a file: beagle writes to a temporary file next to the target and
only keeps it if the content matches. It never overwrites a file, sets no
permission beyond `rw-r--r--` and removes what a save in progress wrote if
you quit; with saves in progress, `q` asks first. The status line shows the
progress.

### OCI image layouts (`P`, `beagle pull`)

`P` in the tag list or a manifest saves the whole artifact as an [OCI image
layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md):
the manifest with every platform, config and layer, and everything attached
to it, as beagle shows it in the referrer tree: referrers (recursively, so
an SBOM's signature too) and cosign's legacy `.sig`/`.att`/`.sbom` tags,
which keep their tag names. `P` on a platform manifest (`enter` on it in an
index) saves just that platform. The prompt works as for `p`; the target is
a new or empty directory, or a layout that already exists, which beagle adds
to.

`beagle pull` does the same without the TUI:

```sh
beagle pull ghcr.io/oras-project/oras:v1.2.0                 # into ./oras-v1.2.0
beagle pull -o k8s --platform linux/arm64 registry.k8s.io/kube-apiserver:v1.32.0
beagle pull --no-referrers --context prod library/app@sha256:…
```

The layout is what other tools read, for example to inspect it offline or
copy it into another (air-gapped) registry:

```sh
oras discover --oci-layout oras-v1.2.0:v1.2.0
oras cp -r --from-oci-layout oras-v1.2.0:v1.2.0 registry.internal/oras:v1.2.0
skopeo copy oci:oras-v1.2.0:v1.2.0 docker-daemon:oras:v1.2.0
```

Every blob and manifest is checked against its digest before it is stored,
and a layout stays consistent if saving stops halfway; a directory beagle
created for a save that fails or is cancelled is removed again.

### Script mode (`beagle ls`)

`beagle ls` prints what the TUI shows instead of opening it: as a table, or
with `-o json` for scripts and `jq`. What it lists depends on the target:

| Target | Lists |
| ------ | ----- |
| `<registry>` | Repositories: the catalog, all Harbor projects, or your namespace on Docker Hub and GHCR |
| `<registry>/<namespace>/` | Repositories of a Docker Hub or GHCR namespace or a Harbor project |
| `<registry>/<repository>` | Tags with digest, kind, platforms or layers, signatures (verified), attachments, build time and push/pull times and scan results where the registry's API has them |
| `<registry>/<repository>:<tag>` or `@<digest>` | The manifest with its signatures and attachments, and its platforms or config and layers |

```sh
beagle ls ghcr.io/oras-project/oras --sort version --limit 5
beagle ls -o json registry.k8s.io/kube-apiserver:v1.32.0 | jq .verification
# tags whose signatures do not verify with the signer of a context
beagle ls --context prod -o json library/app | jq -r '.[] | select(.verification.status != "verified") | .tag'
```

It takes the same flags and contexts as the TUI, also after the target, and
verifies signatures the same way (`--no-verify` skips that). `--sort
registry|version|name` orders the tags, `--limit n` keeps the first `n`
(tags and repositories) and reads only those, and `--all` includes the
`sha256-*` tags of cosign and the referrers fallback. On Docker Hub, tag
lists only resolve digests, because reading manifests counts against its
pull rate limit; `beagle ls` on a single tag reads everything. The exit status
is 0 if everything was read, 1 if something could not be (the rest is still
printed, with the errors on stderr) and 2 for wrong usage. Text from a
registry is printed with control characters made visible, as in the TUI;
JSON escapes them.

### Checking signatures in CI (`beagle verify`)

`beagle verify` checks every signature attached to an artifact, cosign and
Notation, the way the TUI does, lists them and tells by its exit status
whether the artifact is signed by someone you trust:

```sh
beagle verify --certificate-identity-regexp '^https://github.com/my-org/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/my-org/app:v1.0.0
beagle verify --key cosign.pub localhost:5050/demo/app:v1.0.0
beagle verify --context prod -o json library/app:1.4.2 | jq .signatures
```

```text
Reference:     my-org/app:v1.0.0
Digest:        sha256:7b4d4d00be0e8028db86164950285fac63eb3527e53bc6244db18dff95444659
Trust:         Sigstore public good, signer ~^https://github.com/my-org/ (https://token.actions.githubusercontent.com)
Result:        verified

SIGNATURE            FORMAT  STATUS    SIGNER                                                                        ISSUER                                       TIME
sha256:eb8baf25e306  cosign  verified  https://github.com/my-org/app/.github/workflows/release.yml@refs/tags/v1.0.0  https://token.actions.githubusercontent.com  2026-12-14 21:16:02
```

Like `cosign verify`, it succeeds if one signature is valid and trusted:
made with a key you pass with `--key`, by the signer you name with
`--certificate-identity(-regexp)` and `--certificate-oidc-issuer(-regexp)`,
or trusted by your [Notation trust policy](#notation). A context can set all
of these, also per repository. A valid keyless signature without an expected
signer does not count, because anyone can sign keyless; the result then says
who signed. To accept any signer on purpose, pass
`--certificate-identity-regexp '.*' --certificate-oidc-issuer-regexp '.*'`,
as with cosign.

It takes the same flags and contexts as the TUI, also after the target, and
`-o json` for scripts; a context's `no-verify` does not apply. The exit
status is 0 if verified, 1 if not (also if the signatures could not be read
or the trusted root is unavailable) and 2 for wrong usage.

### Config file and contexts

Like kubeconfig contexts, a context stores a registry together with the
settings to use it, so you don't repeat flags. beagle reads
`~/.config/beagle/config.yaml` (or `$XDG_CONFIG_HOME/beagle/config.yaml`),
the file in `$BEAGLE_CONFIG` or the one given with `--config`. It only reads
the file and never writes to it.

```yaml
current-context: prod             # what beagle starts with without arguments
contexts:
  - name: prod
    registry: harbor.example.com  # like the argument: may name a repository and tag
    certificate-identity-regexp: ^https://github.com/my-org/
    certificate-oidc-issuer: https://token.actions.githubusercontent.com
    policies:                     # other signers for some repositories
      - repositories: ["library/*", "team-a/**"]
        keys: [~/keys/team-a.pub]
    notation-config: notation-prod     # Notation trust policy and trust store
  - name: ghcr
    registry: ghcr.io/my-org/my-app
  - name: local
    registry: localhost:5050/demo/app
    sigstore-root: trusted_root.json   # relative to the config file
    no-harbor: true
aliases:
  app: open demo/app:v1.0.0       # :app
  pr: ctx prod                    # :pr
skin:
  value: "#1e1e1e"                # e.g. for a light terminal
```

The settings of a context are named like the flags: `plain-http`, `https`,
`insecure`, `no-harbor`, `no-verify`, `sigstore-root`, `keys` (a list, like
repeated `--key`), `insecure-ignore-tlog`, the four `certificate-...`
settings and `notation-config`. Flags on the command line override the
context. A registry given as argument takes the settings of the first context
for that registry, so `beagle harbor.example.com/library/nginx` also uses
`prod` above.

`policies` trust other signers for the repositories they match (`*` within a
path segment, `**` across segments): a matching policy's keys and identity
replace those of the context; the first match wins. The trusted root stays
that of the context. Policies are for cosign; Notation's trust policy has
registry scopes of its own.

In beagle, `:ctx` lists the contexts and `enter` (or `:ctx <name>`) switches:
beagle connects with that context's own settings and starts over in its
registry. Aliases name commands; they take arguments (`:app` above, or an
alias `r: repo` used as `:r demo/app`) but cannot replace built-in commands.
A skin sets colors by role: `frame`, `title`, `subject`, `counter`, `logo`,
`label`, `value`, `key`, `hint`, `muted`, `selection`, `selection-text`,
`crumb`, `crumb-current`, `error`, `info`, `warn`, `prompt`; colors are ANSI
numbers (`0`-`255`) or `#rrggbb`.

### Tag columns

| Column     | Source                                                        | Registries |
| ---------- | ------------------------------------------------------------- | ---------- |
| `SIGNED`   | Referrers (API or tag fallback), cosign `.sig` tags, Harbor accessories | all |
| `ATTACHED` | Referrers and cosign `.att`/`.sbom` tags                      | all        |
| `CREATED`  | `org.opencontainers.image.created` or the image config        | all without push times |
| `PUSHED`, `PULLED` | Vendor API                                            | Harbor, Docker Hub, GHCR (`PUSHED` only) |
| `VULNS`    | Harbor scan overview, e.g. `C1 H3` (critical/high/...)        | Harbor     |

Times are shown in local time, to the second (`2026-11-27 14:02:31`). Press
`t` or use `:time age` to show ages (`5m`, `3d`) instead.

The tag list hides `sha256-*` tags at first: cosign signature, attestation
and SBOM tags and the referrers tag fallback. What they hold shows in the
`SIGNED` and `ATTACHED` columns and under `r`; `a` lists them too, with an
arrow to the image they belong to (`s` opens it). Old tags in Docker's
deprecated schema 1 format show as `schema1`; beagle does not read them.

`o` sorts the tags by version (highest first, other tags by name after
them), by time (newest first) or by name. Details load only for the tags in
view, so sorting by time covers the tags loaded so far, except on Harbor,
Docker Hub and GHCR, which report push times for all tags (Docker Hub, for
anonymous users, only for the first pages). Sorting by version needs no
details and suits large repositories best.

### Signature verification

beagle verifies cosign signatures the way `cosign verify` does for keyless
signing: the Fulcio certificate chain, the certificate transparency proof, the
transparency log entry (or a timestamp authority) and the signature over the
image digest. It handles Sigstore bundles as written by cosign v3 (OCI 1.1
referrers, or the tag fallback) and the older `sha256-<hex>.sig` tags.

| `SIGNED` | Meaning |
| -------- | ------- |
| `✓ cosign` | At least one signature is valid (and from the expected signer, if you set one) |
| `! cosign` | A signature is valid, but not from the expected signer (Notation: not trusted by the trust policy) |
| `✗ cosign` | Signatures are attached, but none is valid |
| `? notation` | Attached, but cannot be verified: no Notation trust policy for the repository, signed with a key not given with `--key`, or the trusted root or registry was unavailable |
| `… cosign` | Being verified |
| `• cosign` | Attached, not verified (`--no-verify`, or on Docker Hub until you open the manifest) |

Signatures made with a key (`cosign sign --key`) verify against the public
keys you pass with `--key cosign.pub`; any of several keys may match. Like
`cosign verify`, beagle expects them in the transparency log, too; for
signatures made with `--tlog-upload=false` add `--insecure-ignore-tlog`.

A valid signature proves that the holder of an identity signed the image, not
that you should trust that identity: anyone with a GitHub or Google account
can sign keyless. Tell beagle whom you expect, with the same flags as
`cosign verify`, and only those signatures get a `✓`; valid signatures from
anyone else get a `!`:

```sh
beagle --certificate-identity-regexp '^https://github.com/my-org/' \
       --certificate-oidc-issuer https://token.actions.githubusercontent.com \
       ghcr.io/my-org/my-app
```

The identity applies to every repository in the session unless a
[context](#config-file-and-contexts) sets policies for some repositories;
key-signed signatures are trusted by their key. The manifest view of an
image, a Helm chart or any other artifact shows who signed it (email, CI
workflow or key, OIDC issuer, source repository and commit) and when it was
logged; the referrer tree has a `VERIFIED` column for every signature and
signed attestation.

The trust root of the Sigstore public-good instance is fetched via TUF on
first use and cached in `~/.sigstore/root`, shared with cosign. For a private
Sigstore instance or offline use pass its `trusted_root.json` with
`--sigstore-root`. On Docker Hub the tag list does not verify on its own,
because fetching signature manifests counts against the pull rate limit;
opening a manifest verifies its signatures.

#### Notation

beagle verifies Notation signatures (JWS and COSE envelopes) the way
`notation verify` does, with notation's configuration: the trust policy
(`trustpolicy.oci.json` or `trustpolicy.json`) and the X.509 trust stores
under `truststore/x509/` (`ca`, `signingAuthority`, `tsa`). It reads
notation's own directory (`~/Library/Application Support/notation` on macOS,
`~/.config/notation` on Linux) if it holds a trust policy, so what you set up
with `notation cert add` and `notation policy import` applies in beagle too;
`--notation-config <dir>` or a context's `notation-config` names another one.

The trust policy decides per registry scope, e.g.
`registry.example.com/my-org/my-app`, matched against the registry as you
name it in beagle. A valid signature whose certificate chain or identity the
policy does not trust gets a `!`, also at the `audit` level; `skip`, a
repository without a policy and signatures that need a verification plugin
stay `?`. Certificates are checked for revocation (OCSP and CRL, cached like
notation does).

### Content viewer

Press `v` on an SBOM, attestation, vulnerability report or VEX document (in
the referrer tree, or in the manifest view of such an artifact) to see it as a
table with a summary on top. `/` filters the rows, `c` copies the package URL,
vulnerability ID or material of the selected row, and `y` shows the raw JSON.
beagle reads the document, not the media type, so it also opens the SBOMs
Harbor's scanner attaches (`application/vnd.goharbor.harbor.sbom.v1`).

| Content | Formats | Shows |
| ------- | ------- | ----- |
| SBOM | SPDX 2.x JSON, CycloneDX JSON 1.2 to 1.7 | Packages with version, type, license and purl; license summary |
| Provenance | SLSA v0.2 (BuildKit, cosign), SLSA v1 (GitHub, BuildKit) | Builder, source, commit, workflow, build times; materials |
| Vulnerability report | SARIF 2.1.0 (Trivy, Grype), Trivy JSON, cosign `vuln` attestations, CycloneDX vulnerabilities | Findings by severity with package, installed and fixed version |
| VEX | OpenVEX 0.0.1 and 0.2.0, CSAF 2.0 (VEX and security advisories), CycloneDX VEX (1.4 to 1.7) | Statements with status, justification or action, and products |

A CycloneDX SBOM that also lists vulnerabilities, as `trivy image --format
cyclonedx` writes it, has two tables: `tab` switches between the packages and
the findings (or VEX statements, if the vulnerabilities carry an analysis).
A row of tabs above the summary lists the tables, the current one
highlighted; `tab` goes to the next, `shift+tab` back.
All VEX formats use the OpenVEX statuses (`affected`, `not_affected`, `fixed`,
`under_investigation`), so one filter finds a status in each of them.

A vulnerability report shows what VEX documents say about its findings, if
they are attached to the same image: as referrers, as `cosign attest`
attestations (also legacy `.att` tags) or in the same manifest. Opened from
the referrer tree, VEX attached to the image index applies to the reports of
its platform images too. A VEX column names the status of the latest
statement that covers each finding, with its justification or action, and
the summary counts the findings that remain open. Findings that are
`not_affected` or `fixed` are hidden; `a` shows them, dimmed. A statement
covers a finding when it names the vulnerability (or an alias, such as a
GHSA ID) and either the package (by purl, or by name and version) or the
image itself; a statement about an image pinned to another digest
(`pkg:oci/app@sha256:…`) does not count, and neither does a CSAF product
known only by name. beagle reads CycloneDX attestations up to 1 MiB to find
out whether they are VEX, and never downloads larger SBOMs for it.

beagle unwraps what usually sits around these documents: Sigstore bundles and
DSSE envelopes (`cosign attest`, legacy `.att` tags) and in-toto statements.
A manifest can hold several documents, one per layer: a legacy `.att` tag
often carries provenance and an SBOM side by side, and BuildKit keeps its
attestations (`docker buildx build --sbom --provenance`) in an attestation
manifest inside the image index. `v` on such a manifest shows the first
document, and `tab` goes on to the next. `enter` shows the manifest itself
instead: its layers, with each layer's predicate type in the TITLE column;
`v` on a layer starts with that one. beagle recognizes documents by their
content, not by media or predicate types, so CSAF, which has neither, is
found in any artifact or custom attestation. Other in-toto predicates are
shown as a list of keys and values. beagle reads documents up to 64 MiB.
Control characters in what a registry serves show up as symbols (`␛`), so no
document, file or annotation can send escape sequences to your terminal.

### Finding packages in SBOMs (`:find`)

Which of your images ship `xz-utils` 5.6, or log4j? `:find` searches the
SBOMs attached to the images on screen and lists every package that
matches, while it searches:

```text
:find xz-utils                                  part of a package name
:find xz-utils@5.6                              with a version: 5.6, 5.6.1, 5.6.0-r0, not 5.60
:find pkg:maven/org.apache.logging.log4j/log4j-core@2.14   a package URL (its start)
```

Where it searches depends on where you are: in a tag list, manifest or
referrer tree the repository; in a repository list the repositories it
shows, so `/` narrows the search; on Harbor in the project list all
projects shown, except proxy caches, which would fetch from the registries
they mirror. The title says what is searched.

Per repository beagle searches the 3 highest tags by version (as `o`
sorts them; `sha256-*` tags left out), each image once; `a` searches all
tags. It reads SBOMs attached as referrers or cosign `.sbom` tags, SBOM
attestations (cosign `attest --type spdxjson|cyclonedx`, Sigstore bundles,
BuildKit's `--sbom`) and Harbor's generated SBOMs, also those of the platform
images of an index, in SPDX and CycloneDX. SBOMs inside an image are not
attached and not found.

The line above the results tells how far it got: repositories, tags and
SBOMs read, and what could not be read. `esc` stops the search and keeps
what was found. `enter` opens the SBOM filtered to the package, `s` the
image, `c`/`C` copy its reference or a command, `p` saves the SBOM and `/`
filters the results. Every SBOM is read once per session, so a second
search is quick; each search still asks the registry for the tags and
attachments of every repository, which on a large registry takes a while
and can count against rate limits like Docker Hub's.

### Helm charts

`v` on a chart (in the tag list, the manifest view or the referrer tree)
reads the packaged chart in memory and shows what `helm show` would, without
writing it to disk or rendering anything:

- a summary from `Chart.yaml`: version, app version, type, description,
  Kubernetes version, maintainers, sources and what the chart holds
  (templates, CRDs, tests, dependencies, vendored subcharts, values schema)
- the files with what they are (template, helper, CRD, test, subchart, …);
  `enter` opens a text file (templates, YAML, JSON, Markdown up to 1 MiB)
  and a vendored subchart as a chart of its own
- the default values, one row per value, keyed like `helm --set`
  (`image.tag`, `ingress.hosts[0].host`); the comment above or beside a key
  is its description, `# -- …` comments (helm-docs) preferred
- the dependencies with version constraint, the version `Chart.lock` pins,
  repository and condition (`requirements.yaml` for apiVersion v1 charts)
- the README

The files come first; `tab` and `shift+tab` step through the rest. `c`
copies a path, key, repository or line, and `y` shows `Chart.yaml`,
`values.yaml` or the README as it is. The tag list names the app version and
description of each chart in the INFO column.
beagle reads charts up to 64 MiB that unpack to at most 128 MiB.

### Layer files

`f` in the manifest view of an image shows its file system: the layers
applied in order, the way a container runtime does, so what a later layer
deletes or hides (OCI whiteouts) is gone. The LAYER column says which layer
each file comes from. In an index, `f` opens the platform you selected.
`enter` on a single layer shows what that layer changes, deleted files
included.

- `enter` goes into a directory or follows a link, `esc` goes up again
- `enter` on a text file shows it: small files at once, larger ones (up to
  1 MiB) after reading their layer again; `/` searches in it, `n`/`N` jump
  between the matches
- `a` lists all paths, so `/` filters across directories; `c` copies a path
- SIZE is the size of a file, or of everything below a directory; `o`
  sorts by size, largest first, and back by name. With `a` that lists the
  largest files of the image, the question of what makes it big
- `/` also takes size conditions: `/>50M` shows what is larger than 50 MiB,
  `/.so >1M <10M` the `.so` files between 1 and 10 MiB. Operators are `>`,
  `>=`, `<`, `<=` and `=`, units `K`, `M`, `G` (binary, like the SIZE
  column); with all paths the directories are left out
- modes read like `ls -l`; setuid and setgid files stand out

beagle streams the layers, plain tar or gzip, keeps their file lists and
small files in memory and writes nothing to disk unless you save a file
with `p` (see [Saving files](#saving-files)). Every layer is checked
against its digest. Lists stop at a million entries; zstd-compressed layers
are not supported yet.

### Comparing tags

Mark a tag in the tag list with `space`, then press `d` on another one, or
use `:diff <ref> <ref>` (tags or digests of the repository on screen, or
`repo:tag` / `repo@digest` anywhere). beagle compares the older with the newer
one when it knows their build times and shows, switching with `tab`:

| Table | Shows |
| ----- | ----- |
| overview | Digest, kind, platforms, build time, layers, signatures (verified) and attachments side by side |
| platforms | For indexes: which platforms stayed, changed, came or went; `enter` compares one platform |
| layers | For images: layers by digest, in order, with the build step from the image history |
| config | For images: user, entrypoint, cmd, each environment variable, label, port and volume |

The `DIFF` column says `same`, `changed`, `added` or `removed`, so `/changed`
filters for what changed. An image compared with an index counts as its
platform, so `v0.9.0` (an image) and `v1.0.0` (an index) compare platform by
platform.

### Copying commands

beagle only reads. To act on what you see, press `C` on a tag, a manifest or a
node of the referrer tree: beagle lists commands for other tools and shows the
selected one in full below the list. `enter` copies it and goes back, `c`
copies it and stays.

| Selection | Commands |
| --------- | -------- |
| Image or index | `docker pull` by tag and by digest, `cosign verify`, `notation verify`, `cosign tree`, `oras discover` |
| Helm chart, by tag | `helm pull`, `helm show values` and `helm install` with `oci://…` and `--version`, `cosign verify`, `notation verify`, `cosign tree`, `oras discover` |
| Signature, attestation, SBOM, scan report, VEX | `oras pull` to download it; for a cosign attestation `cosign verify-attestation --type <predicate>`, for a signature `cosign verify` or `notation verify`, both on the manifest it is attached to |
| Any manifest | `crane manifest` |

`cosign verify` checks like beagle: with each public key you gave (one command
per key, cosign takes one at a time) and keyless with the expected signer
(`--certificate-identity`, `--certificate-oidc-issuer` or their `-regexp`
forms), or any signer if you set none. A `--sigstore-root` is passed on as
`--trusted-root`, and `--insecure-ignore-tlog` as itself. Commands name the
manifest by digest, so they act on exactly what you selected even if the tag
moves on. For a registry over plain HTTP or with an untrusted certificate each
tool gets its flag for that (`--allow-http-registry`, `--plain-http`,
`--insecure`, …). Helm commands name Docker Hub `registry-1.docker.io`, and
a tag like `1.2.3_build.4` becomes `--version 1.2.3+build.4`, since helm
stores the `+` of a version as `_`.

### Harbor

beagle detects Harbor automatically and starts in a project list instead of
the catalog (which Harbor only allows for system administrators). Projects
lead to their repositories with artifact and pull counts. Anonymous users see
public projects; run `docker login <harbor>` (user, robot account or OIDC CLI
secret) to see private ones. Harbor only reveals its version to logged-in
users, so the header may show "version hidden".

### Docker Hub

Name Docker Hub's registry `docker.io`, like `docker pull` does:
`beagle docker.io/library/nginx`, or `docker.io/nginx` for short. Its other
names (`index.docker.io`, `registry-1.docker.io`) work as well, and so do
URLs of the website you copy from the browser: `hub.docker.com/_/nginx`,
`hub.docker.com/r/bitnami/redis/tags` or the page of one platform image
under `hub.docker.com/layers/...`.

Docker Hub has no catalog, but its API lists the repositories of a user or
organization: `beagle docker.io/bitnami`, a link like `hub.docker.com/u/bitnami`
or `hub.docker.com/orgs/bitnami`, and `:repos <namespace>` inside beagle. A
single name stays an official image when there is one (`docker.io/nginx` is
`library/nginx`, like for `docker pull`); `docker.io/ubuntu/` with a slash
names the namespace instead. The list shows visibility, pulls, stars, the
last update and the description; `beagle docker.io` starts in your own
namespace after `docker login`, else in the Docker Official Images
(`library`). With a repository, `esc` leads to the list of its namespace.

Public repositories work anonymously; after `docker login` beagle uses your
account, which raises the pull rate limit and shows your private
repositories. Anonymous users also get only the first pages of long lists
(the repositories of `bitnami`, the tags of a busy repository): beagle shows
those and says so in the status line. For the API, beagle trades the
credentials for a short-lived token at `hub.docker.com` (personal access
tokens and passwords work, and so does the access token Docker's own sign-in
stores); if that fails, the header says so and the API is used anonymously.
The tag list shows `PUSHED` and `PULLED` from Docker Hub's API and sends only
HEAD requests, which do not count against the rate limit, so signatures are
verified when you open a manifest.

### GHCR

The GitHub Container Registry has no catalog either, but GitHub's packages
API lists the container packages of a user or an organization: start with
`beagle ghcr.io/<owner>` (or `beagle ghcr.io` for your own packages) and
switch owners with `:repos <owner>`. The list shows each package's
visibility, number of versions, last update and the repository it belongs
to; with a repository (`beagle ghcr.io/<owner>/<package>`) `esc` leads back
to the owner's packages. The tag list shows when each tag was pushed
(`PUSHED`). Links to package pages work as arguments too:
`https://github.com/orgs/<org>/packages/container/package/<name>`, the
`…/pkgs/container/<name>` page of a repository, or the package list of an
organization or user.

The packages API answers only requests with a token, even for public
packages: a personal access token (classic) with the `read:packages` scope.
beagle uses the token you gave `docker login ghcr.io` as password, else
`GH_TOKEN` or `GITHUB_TOKEN`, and sends it to `api.github.com` only. Without
a token the registry works as before and the start view says how to add
one. Organizations with SAML single sign-on also want the token authorized
for them.

### Keys

| Key              | Action                                              |
| ---------------- | --------------------------------------------------- |
| `enter`          | Open the selected item                              |
| `r`              | Referrer tree of the selected tag / manifest        |
| `y`              | Raw manifest JSON                                   |
| `v`              | View an SBOM, provenance, scan report, VEX or Helm chart |
| `f`              | Files of an image (in an index: of the selected platform) |
| `tab` / `shift+tab` | Next / previous table of a document (packages, findings) |
| `space`          | Mark a tag for comparison                           |
| `d`              | Compare the marked tag with the selected one        |
| `s`              | Go to the subject of a referrer                     |
| `c`              | Copy the reference to the clipboard (OSC 52)        |
| `C`              | Pick a ready-made command (`docker pull`, `helm install`, `cosign verify`, …) and copy it |
| `p`              | Save the selected layer, manifest or file, or the content shown, to a file |
| `P`              | Save the tag or manifest with everything attached as an OCI image layout |
| `a`              | Show/hide `sha256-*` tags (hidden at first), findings resolved by VEX, or all paths in the file browser |
| `o`              | Sort tags: registry order / version / newest / name; files: by size / name |
| `t`              | Show times as timestamps / age                      |
| `←` `→` / `h` `l` | Scroll columns sideways when they do not fit       |
| `/`              | Filter the current list, or search the text shown   |
| `n` / `N`        | Next / previous match of a text search              |
| `:`              | Command mode (`tab` completes)                      |
| `esc` / `q`      | Back (clears an active filter first)                |
| `ctrl-r`         | Reload                                              |
| `?`              | Help                                                |
| `ctrl-c`         | Quit                                                |

### Commands

| Command                       | Action                          |
| ----------------------------- | ------------------------------- |
| `:repos [namespace]`          | Back to the start view, or the repositories of a namespace (Docker Hub, GHCR) |
| `:projects`                   | Harbor projects                 |
| `:project <name>`             | Repositories of a Harbor project |
| `:repo <name>`                | Open a repository               |
| `:open <repo:tag\|repo@digest>` | Open a manifest              |
| `:referrers <ref>`            | Referrer tree of a manifest     |
| `:diff <ref> <ref>`           | Compare two manifests           |
| `:find <package>[@version]`   | Search the SBOMs of the repositories shown for a package |
| `:ctx [name]`                 | List the contexts, or switch to one |
| `:time [age\|timestamp]`      | Switch the time format (toggles without argument) |
| `:q`                          | Quit                            |

## Development

```sh
make registry      # terminal 1: in-memory registry with referrers API on :5050
make seed          # terminal 2: push demo images, signatures, SBOMs, reports, charts
make run-demo      # open demo/app on localhost:5050 with the demo contexts (try :ctx)
make run           # start beagle against localhost:5050 (public-good trust root)

make registry-noreferrers                 # registry without referrers API on :5051
make seed REGISTRY=localhost:5051
```

The dev registry (olareg) has no catalog API, so `make run` opens on a hint
screen: use `:repo demo/app` (or `demo/chart`, `demo/docs`) to get going.

The demo signatures come from a virtual Sigstore instance; `make seed` writes
its trust root to `bin/demo-trusted-root.json`. `v0.9.0` carries a signature
from another instance and shows up as invalid. `demo/chart:0.2.0` is signed
with a key; `make seed` writes its public key to `bin/demo-cosign.pub`. The
amd64 image of `v1.0.0` also has a Notation signature from a demo CA, whose
trust store and trust policy go to `bin/demo-notation`. The Trivy scan of
`v0.9.0` and the SARIF report of the arm64 image of `v1.0.0` come with VEX
documents that resolve two findings each. `v` on a tag of `demo/chart` shows
the chart.

`make seed` also writes `bin/demo-config.yaml` with contexts for the demo,
which `make run-demo` uses. Its context `demo` expects
`release@beagle.example` as signer, so `demo/docs:latest`, signed by someone
else, shows up as untrusted; `demo-docs-team` has a policy that trusts the
docs signer for `demo/docs`, and `demo-unverified` does not verify at all.
`:app` and `:rc` are aliases for the demo images.

For the content viewer, `demo/app:v1.0.0` carries an SPDX SBOM, a signed SLSA
v1 attestation, a signed CycloneDX SBOM with vulnerabilities, an OpenVEX
document and a legacy `.att` tag with SLSA v0.2 provenance; its arm64 image
has a SARIF scan report and a signed CycloneDX VEX that answers it. `v0.9.0`
has a signed cosign `vuln` attestation and a CSAF VEX document that answers
it, and `v1.1.0-rc.1` is built like `docker buildx build --sbom
--provenance`, with a BuildKit attestation manifest.

To try the comparison, mark `v0.9.0` and press `d` on `v1.0.0` or
`v1.1.0-rc.1`: the demo images share a base layer, change the app layer and
settings, and the release candidate adds a layer, an environment variable and
a port.

The dev registries use ports 5050/5051 because macOS' AirPlay Receiver
occupies port 5000 and answers every request with `403 Forbidden`.

`make test` runs the unit tests (including UI tests against an in-memory
registry), `make cover` prints the coverage per package, `make lint` runs
`go vet` and checks formatting.

See [CLAUDE.md](CLAUDE.md) for architecture notes and conventions.

## Roadmap

1. Signature verification: done for cosign (keyless, `--key`, expected
   signer, policies per repository) and Notation (trust policy and store)
2. SBOM, attestation and vulnerability report viewer (`v`): done for SPDX,
   CycloneDX (SBOM, vulnerabilities and VEX), SLSA provenance, SARIF, Trivy
   JSON, OpenVEX and CSAF, with attached VEX applied to the findings of scan
   reports
3. Config file with registry contexts like kubeconfig (`:ctx`), per-registry
   settings, signature policies per repository, skins and aliases: done
4. Compare two tags (layers, config, platforms, signatures): done
5. Helm chart view (`Chart.yaml`, `values.yaml`, dependencies): done
6. Copy ready-to-use commands (`docker pull`, `helm pull oci://…`,
   `cosign verify`, `oras discover`): done
7. Repository listing where `_catalog` is unavailable and more metadata
   providers: done for GHCR and Docker Hub; ECR, ACR, Quay, GitLab and Harbor
   labels to come
8. Layer file browser (`f`, `enter` on a layer): done for tar and gzip
   layers; zstd to come
9. Script mode without the TUI: done for `beagle ls` (repositories, tags,
   manifests; table or JSON) and `beagle verify`
10. Delete / copy / tag operations behind an explicit read-write mode
11. Downloads: single parts with `p` and whole artifacts with their
    referrers as an OCI image layout (`P`, `beagle pull`): done
12. Search the SBOMs of many repositories for a package (`:find`): done

## Contributing

Bug reports, ideas and pull requests are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md) for how to get started; questions and ideas
are best placed in [Discussions](https://github.com/beagle-oci/beagle/discussions).

## License

beagle is licensed under the [Apache License 2.0](LICENSE).
