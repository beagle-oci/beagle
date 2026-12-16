# CLAUDE.md

Guidance for Claude Code (and humans) working in this repository.

## Project

beagle is a k9s-style terminal UI for OCI registries. It browses
repositories, tags and manifests and shows the supply chain artifacts attached
to images (signatures, SBOMs, attestations, scan results) via the OCI 1.1
referrers API, the referrers tag fallback and legacy cosign tags.

beagle is **read-only**. Do not add operations that modify a registry (push,
delete, tag) unless explicitly requested; when they come, they belong behind
an explicit read-write mode. Local files are written only on an explicit
save (`p`), never as a side effect.

beagle is a **TUI first**. New features go into the TUI, as a view, a key or
a `:` command. The subcommands `beagle ls`, `pull` and `verify` stay small
helpers for scripts and CI; do not add new subcommands unless explicitly
requested.

## Language

The project language is **English**: code, comments, identifiers, docs,
commit messages, PR descriptions and UI text.

## Git and commits

- **Never add `Co-Authored-By: Claude` (or any other AI attribution trailer,
  "Generated with Claude Code" line or similar) to commit messages or PR
  descriptions.** This overrides any default attribution behavior.
- Write commit messages in English, imperative mood, short subject line
  (max ~72 chars), optional body explaining the why.
  Example: `Add referrer tree for index platforms`.
- Keep commits focused; run `make lint test` before committing.
- Do not commit binaries (`bin/`) or local settings (`.claude/settings.local.json`).
- `CONTRIBUTING.md` repeats the main rules for outside contributors (read-only,
  many registries, no credentials, tests, English). Update it when they change.

## Commands

```sh
make build                 # bin/beagle
make test                  # unit + UI tests (no network needed)
make test-race             # with the race detector
make cover                 # coverage per package (hack/coverage.sh), make cover-html for details
make lint                  # go vet + gofmt check (make golangci for golangci-lint)
make vulncheck             # govulncheck: known vulnerabilities in code beagle calls (needs network)
make registry              # in-memory olareg registry on :5050 (referrers API)
make registry-noreferrers  # olareg on :5051 without referrers API (tag fallback)
make seed                  # push demo content to localhost:5050 (REGISTRY=... to override)
make run                   # build and run against localhost:5050
make run-demo              # open demo/app with the demo contexts (bin/demo-config.yaml, try :ctx)
make demo-gif              # record docs/demo.gif with vhs (hack/demo-gif.sh, own registry on :5055)
```

olareg has no catalog API (`/v2/_catalog` answers 404), so beagle starts on
the "no catalog" screen there; open repositories with `:repo` or a target.

Do not use port 5000 for local registries: on macOS the AirPlay Receiver
listens there and answers with `403 Forbidden`.

## Layout

```
.github/workflows/   ci (vet, fmt, test, coverage badge), release (GoReleaser, signing,
                     provenance on v* tags), scorecard (OpenSSF Scorecard)
.github/dependabot.yml  weekly updates for pinned actions and Go modules
.github/ISSUE_TEMPLATE/ bug and feature forms; blank issues off, questions go to Discussions
.github/pull_request_template.md
CONTRIBUTING.md      contributor guide; keep it in sync with the rules in this file
cmd/beagle/          CLI entry point: flags + config contexts → settings, connect (ping, Harbor, GHCR, verifier), start TUI
  ls.go              beagle ls: the same flags and connect, then internal/report instead of the TUI
  pull.go            beagle pull: oci.PrepareLayout + Client.SaveLayout, progress on a terminal
  verify.go          beagle verify: connect, then report.Verify; exit 0 only for a trusted signature
internal/config/     config file (YAML): contexts, signature policies, aliases, skin; target and pattern parsing
internal/meta/       vendor tag metadata types + Provider interface (push/pull, scans), Lister (repositories by namespace)
internal/harbor/     Harbor v2.0 API client (detection, projects, repositories, artifacts), stdlib only
internal/dockerhub/  Docker Hub API client (push/pull times, repositories of a namespace, sign-in), stdlib only
internal/ghcr/       GitHub packages API client for ghcr.io (packages of an owner, push times), stdlib only
internal/oci/        registry access (wraps oras-go v2), no UI code
  client.go          Client: repositories, tags, resolve, manifests, blobs, referrers
  manifest.go        Manifest parsing (OCI + Docker media types)
  classify.go        Kind classification of manifests (signature, sbom, ...) and blobs (config, layer, empty)
  subjecttag.go      cosign legacy tags and referrers tag schema (sha256-<hex>[.sig])
  tree.go            ReferrerTree: recursive referrers + cosign tags + index platforms
  details.go         Attachments (signature formats and refs, attached kinds) and Created (build time)
  layout.go          PrepareLayout, SaveLayout: an artifact with its referrers into an OCI image layout
  ocitest/           in-memory registry (+ fake Harbor, Docker Hub and GitHub APIs) and fixtures for tests
internal/content/    parses SBOMs, provenance, scan reports and VEX into tables, no UI code
  content.go         Document model (fields + tables), Parse (unwraps bundles, DSSE, in-toto statements), generic predicates
  sbom.go provenance.go vuln.go csaf.go   SPDX/CycloneDX, SLSA v0.2/v1, SARIF/Trivy/cosign vuln/OpenVEX, CSAF 2.0
  cdxvulns.go        CycloneDX vulnerabilities: findings, or VEX statements when analyzed
  vex.go             ApplyVEX: marks findings with the VEX statements that cover them (purl matching)
  helm.go            packaged Helm charts (gzip magic in Parse): Chart.yaml, values, dependencies, files, README
  testdata/          real-world shaped samples of every format
internal/layers/     reads layer tar archives (plain, gzip): entries, small files, Find; Merge applies
                     whiteouts; Tree indexes directories and resolves links. No UI code
internal/compare/    compares two manifests into a content.Document (overview, platforms, layers, config)
internal/find/       :find without UI code: Query (name, purl, version prefix), Search walks repositories,
                     the highest tags and their attached SBOMs in the background; Cache by layer digest
internal/report/     beagle ls and verify without UI code: Repositories, Tags (details like the tag list),
                     ReadManifest, Verify (verify.go); table (output.go, control characters made
                     visible) and JSON output
internal/tagsort/    ByVersion: tags as versions, highest first (tag list `o`, beagle ls --sort version)
internal/sigverify/  cosign signature verification with sigstore-go (bundles, legacy .sig tags),
                     Notation with notation-go (notation.go: trust policy and trust store)
  sigtest/           virtual Sigstore instance and Notation CA that sign test and demo content
internal/ui/         Bubble Tea UI
  app.go             root model: view stack, command/filter prompt, header, status
  view.go            view interface, shared messages, formatting helpers
  table.go           table widget with per-row styles + filterable list[T]
  safe.go            sanitize: control characters from registries shown as symbols
  projects.go repos.go tags.go manifest.go referrers.go raw.go contexts.go   the screens
  search.go          / in the raw view (every text shown): textSearch, n/N, matches painted near the view
  verify.go          signature verification in the manifest view
  document.go        content viewer (v): a content.Document as summary + table
  vex.go             finds the VEX attached to a report's subject and applies it (content.ApplyVEX)
  compare.go         compare view (space + d, :diff): loads both sides, renders via documentView
  commands.go        commands view (C): ready-made docker/helm/cosign/notation/oras/crane lines to copy
  files.go           files view (f, enter on a layer): directories of a layer or a whole image;
                     o sorts by size (sizeOf), / takes size conditions (sizefilter.go, list.match)
  find.go            :find view: scope from the views on the stack, polls the Search (findTick)
  save.go            p: saveRequest, the save prompt, writeNewFile (temp file, digest checked, no overwrite)
  layout.go help.go styles.go keys.go
hack/seed/           dev tool that pushes demo content to a registry
hack/demo-gif.sh     records docs/demo.gif from docs/demo.tape (vhs) against a fresh seeded registry
docs/                demo.tape and demo.gif for the README; screenshot.png (a still of the
                     referrer tree, taken by the tape) for directory listings such as Terminal Trove
install.sh           curl | sh installer for GitHub release binaries
.goreleaser.yaml     release build configuration
```

## Architecture notes

- **Views** implement the `view` interface in `internal/ui/view.go` and live on
  a stack in `App` (like k9s: enter pushes, esc pops). Views are pointers and
  mutate themselves in `update`.
- **Never block in `update`.** Registry calls run in `tea.Cmd`s. Results are
  messages that implement `targeted` (carry the view id), so `App` routes them
  to the view that asked even after the user navigated away. Views that can
  reload use a generation counter to drop stale results (see `tagsView`).
- New screens: add a file in `internal/ui`, embed `baseView`, implement the
  interface, push it with `push(newXView(...))`. Add `setFilter`/`filter` if
  the screen should support `/`.
- **Registry access goes through `oci.Client` only.** The UI never imports
  oras-go directly. `oci.Client` caches `remote.Repository` instances so
  oras-go remembers whether the registry supports the referrers API.
- Referrers: oras-go falls back to the tag schema only on HTTP 404;
  `Client.Referrers` also falls back on 400/405/501. Cosign legacy tags
  (`.sig`, `.att`, `.sbom`) are resolved by name with HEAD requests
  (`Client.CosignTags`), like cosign does. Never use the tag list for them:
  registry.k8s.io serves it from a regional mirror that lacks most signature
  tags and still lists some that are gone, but routes requests for the tags
  themselves to the canonical region.
- Docker Hub: manifest GETs count against the pull rate limit, so the tag list
  only issues HEAD requests there (`detailed` in `tagsView.setTags`).
  `config.ParseTarget` folds its other names (`index.docker.io`,
  `registry-1.docker.io`, `registry.hub.docker.com`, `hub.docker.com`) into
  `docker.io` and reads website URLs (`hubWebPath`: `_/nginx`,
  `r/ns/name`, `layers/...`), so everything after it sees `docker.io`;
  `oci.New` maps that to `registry-1.docker.io`.
- Namespaces (Docker Hub, GHCR): `ParseTarget` returns a repository of one
  segment with a trailing slash (`bitnami/`) for a namespace: typed so,
  or from `hub.docker.com/u|orgs/<ns>` and GitHub package lists. `connect`
  turns it into `ui.Options.Namespace` where a `meta.Lister` exists, and into
  a plain repository elsewhere. A single name without the slash is a
  namespace on GHCR always, on Docker Hub only if `library/<name>` does not
  exist (`dockerhub.Client.Exists`). The `dockerhub.Client` (`newDockerHub`)
  is both Provider and Lister; it lists anonymously and, with docker login
  credentials, trades them for a token at POST /v2/auth/token (a stored JWT,
  from Docker's own sign-in, is used as it is). A failed or rejected sign-in
  falls back to anonymous and shows in `About`. With `--insecure` it gets its
  own `http.Client`, so the credentials never go out without TLS
  verification. The namespace view picks its columns from the values the
  Lister returns (`namespaceColumns`). Docker Hub refuses anonymous users
  pages past an offset (HTTP 403 on a later page): `each` returns
  `truncated`, and lists come back with what was read and an error wrapping
  `meta.ErrIncomplete`, which the namespace and tag views show as a warning
  instead of failing.
- GHCR: `cmd/beagle` gives ghcr.io a `ghcr.Client` (`newGitHub`), which is
  both the `meta.Provider` (PUSHED from the package versions) and a
  `meta.Lister`: the root view is then `newNamespaceView` (a `reposView` with
  `listed`), for the owner of the repository, the `Namespace` (`ghcr.io/<owner>`
  has no repository, `connect` turns it into one) or the token's user.
  `:repos <owner>` pushes another one. The packages API wants a token even
  for public packages: `ghcr.FindToken` takes the password of docker login
  ghcr.io, else GH_TOKEN / GITHUB_TOKEN. The token goes to the API base URL
  only (own `http.Client`, pagination links checked) and never into errors.
  Without a token there is no Provider and the Lister returns `ErrNoToken`
  (wraps `meta.ErrNoCredentials`; the view shows its lines instead of a
  flash). Organizations and users have separate paths (`isOrg`, cached), and
  a user's private package versions are only under /user (`isSelf`).
  Package names with slashes go escaped (`tools%2Fcli`). `ParseTarget` reads
  GitHub package page URLs (`githubWebPath`) as ghcr.io references.
- Credentials come from the Docker config / credential helpers
  (`credentials.NewStoreFromDocker`). Never log or display credentials.
- Harbor: `cmd/beagle` calls `harbor.Detect` (GET /api/v2.0/systeminfo). If it
  is Harbor, the root view is `projectsView` instead of the catalog
  `reposView`. The Harbor API uses basic auth with the Docker credentials
  (`oci.Client.Credential`) over `oci.Client.HTTPClient()`. Harbor hides its
  version from anonymous users; detection relies on `auth_mode` too.
  `--no-harbor` disables all of this.
- Tag list: generic columns (SIGNED, ATTACHED, CREATED) come from
  `oci.Attachments`/`oci.Created` and work on every registry. Vendor columns
  (PUSHED, PULLED, VULNS) come from a `meta.Provider` (Harbor, Docker Hub, GHCR),
  chosen in `cmd/beagle`; `setColumns` picks columns from its `Capabilities`.
  New vendors: implement `meta.Provider` in its own stdlib-only package, wire
  it in `cmd/beagle/main.go`, add a fake in `ocitest`.
- Tag details load lazily: `tagsView.loadVisible` only resolves rows in and
  around the visible window; the app calls it after every update (`lazyLoader`).
  Keep per-tag work cheap (manifest, one referrers call, at most config fetch).
- `sha256-*` tags (cosign legacy, referrers fallback) are hidden by default
  (`showAttached`, toggled with `a`); registries such as cgr.dev keep
  thousands of them. Docker schema 1 manifests are not read: the client asks
  for them only after a 404 (`oci.Client.schema1`) to name them
  (`oci.Schema1Error`, `KindSchema1`) instead of reporting "not found".
- Cells can be styled individually (`list.cell`), e.g. green SIGNED, red VULNS.
- `table.layout` decides the visible columns: if all fit, flex columns share
  the free space; otherwise column 0 stays put and the rest scroll sideways
  (`xoff`, ←/→ or h/l), with ◀/▶ in the header marking hidden columns.
- Points in time go through `formatTime` / `annotationTime` (`view.go`): local
  timestamps (`2006-01-02 15:04:05`) by default, ages when `relativeTimes` is
  set (`t` key, `:time`). Views with time columns implement `rowRefresher` so
  the whole stack re-renders when the format changes.
- Rows are colored by `oci.Kind` (`kindStyle` in `styles.go`), the way k9s
  colors rows by status.
- Signature verification (`internal/sigverify`) wraps sigstore-go. Image
  signatures from cosign v2 (new bundle format) and v3 are DSSE bundles with
  the `https://sigstore.dev/cosign/sign/v1` predicate whose statement subject
  is the image digest; older ones are `.sig` tags with a simple signing payload
  and the certificate and Rekor bundle in layer annotations (turned into a
  v0.1 bundle). A verified result reports the identity; beagle does not judge
  it. The trusted root is loaded lazily (TUF, cached in `~/.sigstore/root`) or
  from `--sigstore-root`; SCTs are required whenever it lists CT logs.
  `ui.Options.Verifier == nil` (`--no-verify`) turns verification off. The tag
  list verifies visible rows after their attachments load (not on Docker Hub),
  the manifest view verifies a signature or attestation itself, or the
  signatures attached to anything else (image, index, chart, SBOM, artifact),
  the referrer tree every signature and Sigstore-bundle attestation.
- Key-signed cosign signatures verify against `sigverify.WithKeys` (`--key`),
  one sigstore-go verifier per key with the key as trusted public key
  material (hints are ignored) plus the trusted root for the transparency
  log; `WithoutTlogForKeys` (`--insecure-ignore-tlog`) drops the log
  requirement and the need for the trusted root. `Result.Key` names the key.
- `sigverify.WithIdentity` (`--certificate-identity(-regexp)` plus
  `--certificate-oidc-issuer(-regexp)`, both required like in cosign) checks
  the signer after the signature, so a valid signature by someone else is
  `Untrusted` (`!`) rather than `Invalid`. `Result.Valid()` covers both.
  The policy applies to keyless signatures only.
- Notation signatures verify with notation-go (`sigverify/notation.go`):
  `LoadNotation(dir, registry)` reads the trust policy and trust store of a
  notation config dir (`--notation-config`, a context's `notation-config`,
  or `DefaultNotationDir()` if it holds a trust policy), `WithNotation` adds
  it. Policies match `registry/repo@digest` with the registry as the user
  named it (`client.Host()`). No plugin manager: plugin signatures stay
  unverified. An authenticity failure is `Untrusted` (also at `audit`),
  integrity or other enforced failures `Invalid`, `skip` and no applicable
  policy `Unverified`. Signer and Issuer are the leaf's subject and issuer
  DN. The signed descriptor comes from the referrer's subject, or the
  registry if it has none. Repository policies inherit the parent's Notation.
- `sigverify.WithRepositoryPolicy(match, opts...)` gives matching
  repositories a verifier of their own (keys, identity) that shares the
  parent's trusted root (`sharedMaterial`); `Attached` and `Manifest` pick it
  by repository, so callers just pass the repository. `SourceFor` and
  `ExpectedSigner` describe what applies to a repository.
- Config and contexts: `internal/config` reads the YAML strictly (unknown
  keys are errors), checks it and resolves paths relative to the file. Its
  setting names match the flags. `cmd/beagle` turns a context into
  `settings`, applies the flags that were set on the command line
  (`fs.Visit`), and `connect`s; errors name where a setting came from
  (`--key` or `context "x": keys`). The UI gets the context list and a
  `Switch` func: `:ctx <name>` connects in the background with the context's
  own settings (no flags), then `App.contextSwitched` replaces the env
  (cancelling the old one's requests) and restarts the view stack via
  `start()`. Aliases expand once and never shadow `builtinCommands`; a skin
  sets palette colors by role (`skinColors`) and `buildStyles` rebuilds the
  styles, so styles are assigned in `buildStyles`, not as initialized vars.
  beagle never writes the config file.
- Content viewer: `content.Parse` turns a blob into a `Document` (type,
  summary fields, columns, rows with severity and a copy value). It unwraps
  Sigstore bundles, DSSE envelopes and in-toto statements (up to `maxDepth`)
  and sniffs the format from the JSON, never from media types, because
  registries and tools label the same document differently. New formats get a
  parser that returns a `Document` and a case in `parse` / `parseStatement`,
  plus a sample in `testdata`. Unknown predicate types are sniffed like plain
  documents before falling back to key/value rows. VEX formats share the
  OpenVEX status vocabulary (CSAF `known_affected` → `affected`, ...) and
  columns, so filters work across them. A `Document` has a main `Table` and
  optionally `More` (a CycloneDX SBOM with vulnerabilities). `documentView`
  (`v` in the referrer tree and the manifest view) reads every layer of the
  manifest that parses (capped at `maxDocumentSize`) and starts with the
  selected layer or the first document. tab steps through all tables of all
  documents (a cosign `.att` with provenance and SBOM, a CycloneDX SBOM with
  vulnerabilities). Keep it that way: `enter` shows structure (manifest,
  layers), `v` shows content, without a list in between. The manifest view
  labels attestation layers with their predicate type annotation
  (`layerTitle`). Content is untrusted: never execute or follow anything in
  it, and keep the parsers tolerant of missing fields.
- Helm charts: `content.Parse` sniffs gzip and reads the chart archive in
  memory (`parseHelmChart`), never on disk, with caps on unpacked size,
  file count and values rows (`maxChartUnpacked`, `maxChartFiles`,
  `maxValueRows`; variables so tests can lower them). Nothing in a chart is
  rendered. Tables, in this order: files (`chartFileKind`; first, since they
  lead into everything else), values (flattened like `helm --set`,
  descriptions from YAML comments via `yaml.Node`, helm-docs `# --`
  preferred, commented-out YAML dropped), dependencies (Chart.lock pins),
  README (wrapped at `readmeWidth`). `Table.Source`/`SourceName` hold the
  file a table shows; `y` in `documentView` opens it (`newRawTextView`)
  instead of the binary layer. Rows of the files table keep text files and
  vendored subcharts in `Row.Content` (caps `maxChartView`, `maxSubchart`,
  `maxChartKept`); `enter` opens them (`documentView.openFile`: a subchart
  as a chart view, text in the raw view). `loadDocuments` reads chart layers
  (`isChartLayer`) besides textual ones; the tag list offers `v` for kinds
  with content and fills INFO for charts from the config (`chartInfo`).
- Copying commands (`C` in the tag list, manifest view and referrer tree):
  `commandsView` fetches the manifest, builds a `commandTarget` (kind,
  subject via `documentSubject` or the tree parent, cosign predicate types
  without `cosign/sign`, Notation or not) and lists `commandTarget.commands`.
  Commands always name the manifest by digest (`docker pull` and helm also by
  tag). Transport flags per tool come from `transportFlags` (plain HTTP:
  `Client.PlainHTTP`, untrusted TLS: `Client.Insecure`); words are quoted
  with `shellQuote`. `cosign verify` flags come from
  `sigverify.Verifier.CosignChecks(repo)`, which mirrors the verifier
  (repository policy, key paths from `LoadKey`, identity flags kept by
  `NewIdentity`, `--trusted-root` from `NewFromFile`,
  `--insecure-ignore-tlog`); keep it in step when verification options
  change. beagle never runs these commands. `c` and `C` share one line in the
  header and the help (`copyHint`), which have no room for another.
- Layer files: `f` in the manifest view (an image, or the selected platform
  of an index) pushes `newImageFilesView`, `enter` on a tar layer
  (`isTarLayer`, Helm charts included) `newLayerFilesView`. The view streams
  each layer through `oci.Client.OpenBlob`, which checks size and digest at
  the end, so `layers.Read` and `layers.Find` always read to the end.
  `layers.Read` sniffs gzip and zstd magic (zstd: `ErrZstd`, no dependency
  for it yet), keeps entries (`maxFileEntries`) and small files
  (`keepFileSize`, `maxKeptContent`); larger files up to `maxOpenSize` are
  read again from their layer (`newLayerFileView`, a `long` rawView). Merging
  and indexing happen in the command, not in `update`. A single layer lists
  its whiteouts as deleted entries; `layers.Merge` applies them in two passes
  per layer (deletions first). Reading has no timeout but stops when the
  view leaves the stack: `App.truncate` calls `close` on views that
  implement `closer`, and `esc`/`q` ask a `backer` first (the files view
  goes up a directory or leaves the flat list). Reloads bump `gen` so the
  cancelled read's result is dropped. `v` and `f` share one help line
  (`viewHint`).
- With more than one table, `documentView.summary` starts with a tab row
  (`tabBar`, labels from `tabLabels`: table items, or document types when
  the view holds several documents); if it does not fit, the tabs around
  the current one show, with ‹ › for the rest.
- Saving (`p`): a view answers `keys.Save` with `askSave(saveRequest)`
  (`saveBlob` streams through `OpenBlob`, `saveBytes` writes what beagle
  read already, the files view uses `layers.Extract`); the app asks for the
  path in `modeSave` and runs `startSave`. `writeNewFile` writes to a
  `.beagle-*.part` file next to the target and links it into place only if
  `write` succeeded, which for registry content means the digest matched;
  it never overwrites (`os.Link`, or a checked rename where file systems
  lack hard links) and sets 0644. Names from a registry go through
  `safeFileName`; the path the user types is theirs. The prompt starts with
  `suggestedPath` (working directory, home as `~`, see `homePath`), and the
  result stays `savedFlashDuration`. Quitting with saves in
  progress asks first (`App.quit`), and main calls `RemovePartialFiles`.
  `p` and `P` share the help line with `c/C` (`copySaveHint`).
- OCI layouts (`P`, `beagle pull`): `oci.PrepareLayout` accepts a new or
  empty directory or an existing layout (`created` says the caller may
  remove it again on failure); `Client.SaveLayout` copies with oras-go
  (`oras.Copy`/`CopyGraph` into `content/oci`, which verifies digests and
  lists every manifest in index.json), then copies every referrer and
  cosign tag of `ReferrerTree`, tagging cosign tags with their names. A
  digest reference gets no name in the layout. In the TUI, `saveLayout`
  is a `saveRequest` with `layout` instead of `write`; `layoutTarget`
  picks the directory and `saveLayoutTo` removes a directory it created if
  saving fails (`partialDirs` on quit).
- Script mode: `main` hands `beagle ls …` to `list` (ls.go) before the TUI's
  `setup`. Both use `newFlags` and `cliFlags.parse`, which accepts flags
  after the target (`parseArgs`), and `connect`. The level follows the
  target: a reference lists the manifest, a repository its tags, a
  namespace (`ns/`, on Harbor a project) or the registry its repositories.
  `report.Tags` reads per tag what the tag list reads (manifest, Attachments,
  Created, chart config, verification, `meta.Provider`), concurrently, and
  on Docker Hub (`Source.PullLimited`) only resolves digests. Keep it in
  step with `tagsView.resolve`. JSON field names are camelCase like OCI's
  (`mediaType`), times are UTC with `omitzero`; they are an interface for
  scripts, so rename nothing without need. Exit status: 0 ok, 1 something
  could not be read (the rest is printed), 2 wrong usage (`flagError`,
  `errUsage`). Warnings (incomplete lists, failed vendor APIs, attachment
  errors) go to stderr and do not change the status.
- `beagle verify` (verify.go) shares the flags without `--no-verify`
  (`newFlags(…, false)`) and ignores a context's `no-verify`, which config
  allows only without other verification settings. `report.Verify` resolves
  the reference (HEAD, no Docker Hub pull), verifies every signature of
  `Attachments` and sets `Verified` only for a `Verified` result that is
  trusted: `Result.Key` set, Notation (its trust policy decides), or an
  expected signer for the repository (`Verifier.ExpectedSigner`). A valid
  keyless signature without one is not enough, like in cosign; `Reason`
  says so. Exit status: 0 verified, 1 not (or not readable), 2 usage. It is
  a security gate: never let a weaker result exit 0.
- Untrusted text: registries control names, annotations, documents and
  files. `list.refresh` (table cells), `renderSummary` and `formatContent`
  pass text through `sanitize` (`ui/safe.go`), which shows control
  characters as symbols. New ways of putting registry content on screen
  must go through one of them or `sanitize`.
- VEX on findings: findings rows carry an unexported `*finding` (with purl
  where the report has one) and VEX documents unexported `vexStatement`s
  (vulnerability and aliases, products, status, why, time), filled by every
  VEX parser. `content.ApplyVEX(report, vex, subjects...)` adds a VEX column
  before TITLE (only if a statement matched), sets `Row.VEX`, recounts the
  Findings field and adds a VEX field; the latest statement wins. Products
  are the artifact (purls of type oci/docker, IRIs, a CycloneDX BOM's own
  component), optionally narrowed by subcomponents, or a package; an
  artifact pinned to a digest only matches the subjects, and CSAF products
  without a purl are ignored, since they cannot be told apart from other
  versions. Matching errs on the side of not hiding a finding.
  `ui/vex.go` collects the VEX: other layers of the same manifest, then
  referrers and cosign `.att` tags of the report's subject and, from the
  referrer tree, its ancestors (`ancestors`). It picks candidates by type
  (`mayHoldVEX`, `wantLayer`) so SBOMs are not downloaded; CycloneDX is
  read up to `maxVEXProbe`. `documentView` hides `Row.Resolved()` rows
  unless `a` toggles `showResolved`.
- Comparing: `compare.Compare(old, new Side)` is pure (no I/O) and returns a
  `content.Document` whose tables have a `DIFF` column (`same`, `changed`,
  `added`, `removed` in `Row.Severity` too, which `severityStyle` colors).
  Layers diff along the longest common subsequence of digests; the history
  entries that are not empty layers name each layer. An image counts as its
  config's platform against an index. `ui.newCompareView` reuses
  `documentView` with its own `load` (both sides in parallel: manifest,
  image config, referrers plus cosign legacy tags by name, verification) and
  `open` (enter on a platform pushes the comparison of that platform).
- Referrer rows of Sigstore-bundle attestations are labeled with their
  predicate type (`dev.sigstore.bundle.predicateType`), since all bundles
  share one artifact type.
- Text search: the raw view (manifests, blobs, text files of layers and
  charts) is a `searcher`, a `filterable` whose `/` searches: the header
  says "search", the title counts the matches. `textSearch` keeps matches as
  byte offsets in the lines without escape sequences (lower-case queries
  match either case, A-Z only, so offsets hold) and paints only those from a
  screen above to a screen below the view (`highlighted(lo, hi)`), with
  `ansi.Cut` so the JSON colors around a match stay; `scrolled` repaints
  when the view leaves that range. A single common letter in 2 MiB of JSON
  takes about 0.1s this way; painting every match took seconds. As typed,
  the search starts from the top line shown when it began; `n`/`N` wrap.
- Files view sizes: `sizeOf` is a file's size or a directory's total
  (`Tree.Size`); with all paths (`a`) directories have none (-1), since
  their files are listed too, and links, whiteouts and devices never have
  one. `o` sorts by it, largest first (stable, so ties keep the name order);
  size conditions in the filter (`>10M`, `<=1.5K`, `=0`; binary units like
  `humanSize`) need one. `list.match` lets a view replace the filter's
  substring match; without size conditions the files view matches exactly
  like the default.
- Flex columns are capped at their natural width (water-filling in
  `fitLayout`); the last flex column takes the remaining space. The header
  shortens long info values (down to `minInfoWidth`) before the key hints.
- `:find` (`ui/find.go`, `internal/find`): the scope comes from the views on
  the stack, top down: a tag list, manifest, referrer tree or document → its
  repository; a repository list → the repositories it shows (filter
  applied); the Harbor projects → the repositories of the projects shown,
  except proxy caches (asking them would make Harbor ask the registries
  they cache). `find.Search` runs in the background (4 repositories at once,
  `requestTimeout` per step) and the view polls it with `findTickMsg` every
  `findTick` (tests shorten it below the harness's 150ms). Per repository
  it searches the `findTags` highest tags by `tagsort.ByVersion` (`a`: all),
  sha256-* tags left out, each image once. SBOMs are referrers or cosign
  `.sbom` tags of kind SBOM, attestations whose predicate type is an SBOM
  (Sigstore bundles by annotation, cosign `.att` and BuildKit attestation
  manifests by layer annotation), also those of an index's platform images;
  `content.Parse` reads them and `Document.Packages` lists the packages.
  `env.sboms` caches them by layer digest for the connection; errors are not
  cached. esc stops a running search (`backer`) before it leaves the view.

## Testing

- Tests must not need network access or a real registry. Use
  `internal/oci/ocitest` (`ocitest.New()`, `ocitest.Seed()`); toggle
  `ReferrersAPI`, `ReferrersDisabledStatus` and `Catalog` to cover registry
  variants, and set `Harbor` for the fake Harbor API (private projects,
  proxy cache projects, basic auth, pagination, artifacts with push/pull
  times, accessories and scans). `ocitest.Hub` fakes the Docker Hub API (tags,
  repositories of a namespace, sign-in, private repositories),
  `ocitest.GitHub` the GitHub packages API over a `Registry`.
- UI tests (`internal/ui/app_test.go`) drive the real `App` through a harness
  that executes commands synchronously and asserts on the rendered screen.
  Set `BEAGLE_SNAPSHOT_DIR=/some/dir` to dump colored screens (`*.ansi`).
  The harness switches the prompt cursor to static (no blink timers) and
  replaces `copyToClipboard`, so copies can be asserted via `h.copied`.
- `cmd/beagle` keeps everything except starting the TUI in `setup`, so CLI
  startup (flags, contexts, ping, auth errors, Harbor detection) is tested
  too. Its tests `isolate` the Docker credentials and the beagle config
  (`BEAGLE_CONFIG`, `XDG_CONFIG_HOME`), so a developer's files never leak in;
  `writeConfig` writes a config with a trusted root and key next to it.
  `internal/ui/contexts_test.go` switches contexts against two fake
  registries; `compare_test.go` compares images and indexes with configs,
  history and signatures (`compareRegistry`).
- Signatures in tests come from `sigtest` (sigstore-go's virtual Sigstore:
  Fulcio, Rekor, TSA in memory): `SignImage` (cosign v3 bundle), `Attest`,
  `AttestPredicate` (an attestation with your own predicate), `SignMessage`,
  `SignLegacy` (.sig payload + annotations), and with a
  `NewKeyPair`: `SignImageWithKey`, `SignLegacyWithKey`. Verify them with
  `sigverify.New(s.Material())`; a second `sigtest.New()` gives an untrusted
  instance for invalid signatures. Notation: `sigtest.NewNotation(name,
  subject)` is a CA with a code signing certificate (trusted identities need
  C, ST and O in the subject), `Sign(desc)` makes a JWS envelope and
  `WriteNotationConfig(dir, policies, cas...)` a trust policy and trust
  store for `sigverify.LoadNotation`. cmd tests point `defaultNotationDir`
  at a temp dir (`isolateConfig`), since macOS ignores `XDG_CONFIG_HOME`.
  `internal/ui/verify_test.go` pushes signed
  images to `ocitest` (`signedRegistry`), `document_test.go` SBOMs, reports,
  VEX, a signed provenance and a BuildKit attestation manifest
  (`contentRegistry`), `vex_test.go` an index whose reports have VEX
  attached in every way (`vexRegistry`), `chart_test.go` a packaged chart
  (`chartRegistry`). `internal/content` tests parse the
  files in `testdata`.
- Coverage: `make cover` / CI summary. It counts cross-package coverage and
  excludes `ocitest` and `hack/`. Keep it at or above ~90 %; new code comes
  with tests.
- The README coverage badge reads `coverage.json` (shields.io endpoint format)
  from the `badges` branch. The `coverage-badge` job in `ci.yml` force-pushes
  it there after every push to `main` (`COVERAGE_BADGE` in `hack/coverage.sh`).
  Never commit to the `badges` branch by hand.
- For manual end-to-end checks use `make registry` + `make seed` (or
  `registry-noreferrers` on :5051) and run beagle against them.

## Releasing

- Releases are built by GoReleaser (`.goreleaser.yaml`) in the `release`
  GitHub workflow when a `v*` tag is pushed:
  `git tag v0.1.0 && git push origin v0.1.0`.
- Archives are named `beagle_<os>_<arch>.tar.gz` **without a version** so
  `install.sh` can use `.../releases/latest/download/<archive>`. Do not change
  the name template without updating `install.sh`.
- `install.sh` must stay POSIX `sh` (no bashisms), verify checksums and keep all
  logic inside `main` so a partially downloaded script does nothing.
  Check it with `shellcheck -s sh install.sh`.
- GoReleaser also publishes a Homebrew cask (`homebrew_casks`) to
  `beagle-oci/homebrew-tap` with the `HOMEBREW_TAP_GITHUB_TOKEN` secret (a
  fine-grained token with contents write on the tap). Without that secret the
  release fails after the GitHub release was created. The cask removes the
  macOS quarantine attribute because the binaries are not notarized.
- Re-record `docs/demo.gif` (`make demo-gif`, needs vhs) when the screens in
  it change visibly. `docs/demo.tape` navigates by keys and filters, so new
  demo content in `hack/seed` can shift what it shows; check the GIF.
- Test the release config locally: `goreleaser check` and
  `goreleaser release --snapshot --clean` (output in `dist/`).
- The `ci` workflow runs vet, gofmt, golangci-lint and tests on pushes to
  `main` and on PRs. golangci-lint uses `.golangci.yml` (the standard
  linters; unchecked Close, os.Remove and fmt.Fprint* are fine) and the
  version in ci.yml (v2.16.0), which Dependabot does not raise. Keep it at
  0 issues; a `//nolint:<linter> // reason` needs a reason.
- The `vulncheck` workflow runs govulncheck (`make vulncheck`) on pushes to
  `main`, on PRs and weekly; the release workflow runs it before
  GoReleaser, so no release ships a known vulnerability in code beagle
  calls. govulncheck checks the standard library of the Go that runs it:
  the `toolchain` line in go.mod, which setup-go installs in CI and
  releases. Keep it at the latest patch release of the Go version in use
  (`go get toolchain@go1.27.N`); the weekly run fails when a newer patch
  fixes something beagle calls. Module updates come from Dependabot.
- Releases are signed: GoReleaser creates an SPDX SBOM per archive (syft) and
  signs `checksums.txt` keyless with cosign (`checksums.txt.sigstore.json`);
  `actions/attest-build-provenance` adds SLSA provenance. `install.sh`
  verifies the signature when cosign is installed. The cosign identity is the
  release workflow path; renaming `release.yml` or the repo breaks
  verification in `install.sh` and the README.
- All GitHub Actions are pinned to commit SHAs with a `# vX.Y.Z` comment
  (OpenSSF Scorecard "Pinned-Dependencies"); Dependabot updates them. Keep
  top-level workflow permissions read-only and grant writes per job.
- `scorecard.yml` follows the official example: no `run` steps, env vars or
  extra actions in its job, or api.scorecard.dev rejects the results.
- Security reports go through GitHub Security Advisories (`SECURITY.md`).

## Code style

- `gofmt`, standard Go naming, small focused functions.
- Wrap errors with context (`fmt.Errorf("...: %w", err)`); show user-facing
  errors via `flashErr`.
- Keep dependencies minimal: oras-go v2, Bubble Tea v1, bubbles, lipgloss.
  Vendor API clients (like `internal/harbor`) use the standard library only.
- Keybindings live in `keys.go`; add new ones there and to the help screen
  (`help.go`) and the README.
