// Command beagle is a k9s-style terminal UI for OCI registries.
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/beagle-oci/beagle/internal/config"
	"github.com/beagle-oci/beagle/internal/dockerhub"
	"github.com/beagle-oci/beagle/internal/ghcr"
	"github.com/beagle-oci/beagle/internal/harbor"
	"github.com/beagle-oci/beagle/internal/meta"
	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/sigverify"
	"github.com/beagle-oci/beagle/internal/ui"
)

// version is set at build time via -ldflags "-X main.version=...". Without
// it, the module version Go records takes its place (go install ...@v0.13.0).
var version = "dev"

func init() {
	if version == "dev" {
		info, ok := debug.ReadBuildInfo()
		version = cmp.Or(moduleVersion(info, ok), version)
	}
}

// moduleVersion is the version of the main module in the build info, or ""
// for a build from a checkout without version control information.
func moduleVersion(info *debug.BuildInfo, ok bool) string {
	if !ok || info == nil || info.Main.Version == "(devel)" {
		return ""
	}
	return info.Main.Version
}

const usage = `beagle - sniff around OCI registries

Usage:
  beagle [flags] <registry>[/<repository>[:<tag>|@<digest>]]
  beagle [flags] --context <name> [<repository>[:<tag>|@<digest>]]
  beagle [flags]                      (the current-context of the config file)
  beagle ls [flags] <target>          (print instead of browsing, see beagle ls -h)
  beagle pull [flags] <target>        (save as an OCI image layout, see beagle pull -h)
  beagle verify [flags] <target>      (check the signatures, see beagle verify -h)

On Harbor, beagle lists projects via the Harbor API (no admin rights needed).
On GHCR and Docker Hub, it lists the repositories of a user or organization
via their APIs (GHCR needs a token: docker login ghcr.io, GH_TOKEN or
GITHUB_TOKEN).

Contexts in the config file (~/.config/beagle/config.yaml, $BEAGLE_CONFIG or
--config) store registries with their settings; flags override them. A
registry given as argument takes the settings of the first context for it.

Examples:
  beagle ghcr.io/oras-project/oras
  beagle ghcr.io/oras-project
  beagle docker.io/bitnami
  beagle localhost:5050
  beagle --insecure harbor.example.com/library/nginx:1.27
  beagle --context prod library/nginx

Flags:
`

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "ls":
			os.Exit(list(context.Background(), os.Args[2:], os.Stdout, os.Stderr))
		case "pull":
			os.Exit(pull(context.Background(), os.Args[2:], os.Stdout, os.Stderr))
		case "verify":
			os.Exit(verify(context.Background(), os.Args[2:], os.Stdout, os.Stderr))
		}
	}
	opts, err := setup(os.Args[1:], os.Stdout, os.Stderr)
	if errors.Is(err, errDone) {
		return
	}
	if err == nil {
		_, err = tea.NewProgram(ui.New(opts), tea.WithAltScreen()).Run()
		// Saves cancelled by quitting leave temporary files behind.
		ui.RemovePartialFiles()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "beagle:", err)
		os.Exit(1)
	}
}

// errDone tells main that setup already handled the invocation (--help,
// --version) and there is nothing to start.
var errDone = errors.New("done")

// connectTimeout bounds connecting to a registry.
const connectTimeout = 15 * time.Second

// settings say how to connect to a registry: from a context, flags or both.
type settings struct {
	context                    string
	target                     string
	plainHTTP, https, insecure bool
	noHarbor                   bool
	verify                     verifySettings
}

// verifySettings set up signature verification. The ...From fields name
// where a setting came from, for errors.
type verifySettings struct {
	disabled               bool
	trustedRoot, rootFrom  string
	signer                 config.Signer
	keysFrom, identityFrom string
	policies               []config.Policy
	policiesFrom           string
	// notationDir holds a Notation trust policy and trust store; empty
	// means notation's own configuration, if it has a trust policy.
	notationDir, notationFrom string
}

// defaultNotationDir is where notation keeps its configuration; tests
// change it.
var defaultNotationDir = sigverify.DefaultNotationDir

// fromContext takes the settings of a context.
func fromContext(c *config.Context) settings {
	in := fmt.Sprintf("context %q: ", c.Name)
	return settings{
		context:   c.Name,
		target:    c.Registry,
		plainHTTP: c.PlainHTTP,
		https:     c.HTTPS,
		insecure:  c.Insecure,
		noHarbor:  c.NoHarbor,
		verify: verifySettings{
			disabled:     c.NoVerify,
			trustedRoot:  c.SigstoreRoot,
			rootFrom:     in + "sigstore-root",
			signer:       c.Signer,
			keysFrom:     in + "keys",
			identityFrom: in + "certificate-identity(-regexp) and certificate-oidc-issuer(-regexp)",
			policies:     c.Policies,
			policiesFrom: in,
			notationDir:  c.NotationConfig,
			notationFrom: in + "notation-config",
		},
	}
}

// keyFiles collects repeated --key flags.
type keyFiles struct{ files *[]string }

func (k keyFiles) String() string {
	if k.files == nil {
		return ""
	}
	return strings.Join(*k.files, ",")
}
func (k keyFiles) Set(v string) error { *k.files = append(*k.files, v); return nil }

// cliFlags are the flags beagle and beagle ls share.
type cliFlags struct {
	*flag.FlagSet
	cli         settings
	configPath  *string
	contextName *string
	showVersion *bool
}

// newFlags defines the shared flags; usageText precedes their defaults in
// -h. noVerify adds --no-verify, which beagle verify does without.
func newFlags(name, usageText string, stderr io.Writer, noVerify bool) *cliFlags {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usageText)
		fs.PrintDefaults()
	}
	f := &cliFlags{FlagSet: fs}
	cli := &f.cli
	cli.verify.rootFrom, cli.verify.keysFrom = "--sigstore-root", "--key"
	cli.verify.identityFrom = "--certificate-identity(-regexp) and --certificate-oidc-issuer(-regexp)"
	cli.verify.notationFrom = "--notation-config"
	f.configPath = fs.String("config", "", "read contexts, aliases and skin from this `file` (default ~/.config/beagle/config.yaml)")
	f.contextName = fs.String("context", "", "use this context of the config file")
	fs.BoolVar(&cli.plainHTTP, "plain-http", false, "use HTTP instead of HTTPS (default for localhost)")
	fs.BoolVar(&cli.https, "https", false, "force HTTPS, even for localhost")
	fs.BoolVar(&cli.insecure, "insecure", false, "skip TLS certificate verification")
	fs.BoolVar(&cli.noHarbor, "no-harbor", false, "do not use the Harbor API, even if the registry is Harbor")
	if noVerify {
		fs.BoolVar(&cli.verify.disabled, "no-verify", false, "do not verify signatures")
	}
	fs.StringVar(&cli.verify.trustedRoot, "sigstore-root", "", "verify against this `trusted_root.json` instead of the Sigstore public-good instance")
	signer := &cli.verify.signer
	fs.Var(keyFiles{&signer.Keys}, "key", "verify key-signed cosign signatures with this public `key` file (repeatable)")
	fs.BoolVar(&signer.InsecureIgnoreTlog, "insecure-ignore-tlog", false, "accept key-signed signatures without a transparency log entry")
	fs.StringVar(&signer.CertificateIdentity, "certificate-identity", "", "trust keyless signatures only from this `signer` (email or URI)")
	fs.StringVar(&signer.CertificateIdentityRegexp, "certificate-identity-regexp", "", "trust keyless signatures only from signers matching this `regexp`")
	fs.StringVar(&signer.CertificateOIDCIssuer, "certificate-oidc-issuer", "", "trust keyless signatures only from this OIDC `issuer`")
	fs.StringVar(&signer.CertificateOIDCIssuerRegexp, "certificate-oidc-issuer-regexp", "", "trust keyless signatures only from OIDC issuers matching this `regexp`")
	fs.StringVar(&cli.verify.notationDir, "notation-config", "", "verify Notation signatures with the trust policy and trust store in this `dir` (default notation's own, if it has a trust policy)")
	f.showVersion = fs.Bool("version", false, "print the version and exit")
	return f
}

// parse parses flags and the target, in any order, loads the config file
// and works out the settings. It returns errDone after --help and
// --version.
func (f *cliFlags) parse(args []string, stdout io.Writer) (settings, *config.Config, error) {
	args, err := parseArgs(f.FlagSet, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return settings{}, nil, errDone
		}
		return settings{}, nil, flagError{err}
	}
	if *f.showVersion {
		fmt.Fprintln(stdout, "beagle", version)
		return settings{}, nil, errDone
	}
	cli, signer := f.cli, f.cli.verify.signer
	set := map[string]bool{}
	f.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	if set["no-verify"] && cli.verify.disabled &&
		(cli.verify.trustedRoot != "" || len(signer.Keys) > 0 || signer.InsecureIgnoreTlog || signer.IdentitySet() || cli.verify.notationDir != "") {
		return settings{}, nil, errors.New("--no-verify excludes the other verification flags")
	}

	path, explicit := config.DefaultPath()
	if *f.configPath != "" {
		path, explicit = *f.configPath, true
	}
	cfg := &config.Config{}
	if path != "" {
		if cfg, err = config.Load(path, explicit); err != nil {
			return settings{}, nil, err
		}
	}

	s, err := chooseSettings(cfg, *f.contextName, args)
	if errors.Is(err, errUsage) {
		f.Usage()
	}
	if err != nil {
		return settings{}, nil, err
	}
	return s.override(cli, set), cfg, nil
}

// parseArgs parses flags that come before, between or after the arguments,
// which it returns. "--" ends the flags.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var out []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return out, nil
		}
		if i := len(args) - len(rest) - 1; i >= 0 && args[i] == "--" {
			return append(out, rest...), nil
		}
		out, args = append(out, rest[0]), rest[1:]
	}
}

// setup parses the arguments, connects to the registry and returns the UI
// options. It does everything except starting the TUI, so it can be tested.
func setup(args []string, stdout, stderr io.Writer) (ui.Options, error) {
	f := newFlags("beagle", usage, stderr, true)
	s, cfg, err := f.parse(args, stdout)
	if err != nil {
		return ui.Options{}, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	opts, err := connect(ctx, s)
	if err != nil {
		return ui.Options{}, err
	}
	opts.ConfigPath = cfg.Path
	opts.Aliases = cfg.Aliases
	opts.Skin = cfg.Skin
	for _, c := range cfg.Contexts {
		opts.Contexts = append(opts.Contexts, ui.ContextInfo{Name: c.Name, Registry: c.Registry, Signatures: describeVerification(&c)})
	}
	opts.Switch = func(ctx context.Context, name string) (ui.Options, error) {
		c, ok := cfg.Context(name)
		if !ok {
			return ui.Options{}, fmt.Errorf("unknown context %q", name)
		}
		ctx, cancel := context.WithTimeout(ctx, connectTimeout)
		defer cancel()
		return connect(ctx, fromContext(c))
	}
	return opts, nil
}

// errUsage marks errors that come with the usage text.
var errUsage = errors.New("usage")

// flagError is a mistake in the flags, which the flag package has already
// reported together with the usage text.
type flagError struct{ err error }

func (e flagError) Error() string { return e.err.Error() }
func (e flagError) Unwrap() error { return e.err }

// chooseSettings picks the context and target: the named context with an
// optional repository, a registry argument with the settings of its first
// context, or the current context.
func chooseSettings(cfg *config.Config, name string, args []string) (settings, error) {
	if len(args) > 1 {
		return settings{}, fmt.Errorf("%w: expected one registry argument, got %d", errUsage, len(args))
	}
	switch {
	case name != "":
		c, ok := cfg.Context(name)
		if !ok {
			return settings{}, unknownContext(cfg, name)
		}
		s := fromContext(c)
		if len(args) == 1 {
			// The argument is a repository in the context's registry,
			// possibly named with the registry (under any of its names).
			host, _, _ := config.ParseTarget(c.Registry)
			s.target = args[0]
			if h, _, _ := config.ParseTarget(args[0]); !strings.EqualFold(h, host) {
				s.target = host + "/" + args[0]
			}
		}
		return s, nil
	case len(args) == 1:
		host, repo, _ := config.ParseTarget(args[0])
		c, ok := cfg.ForRegistry(host)
		if !ok {
			return settings{target: args[0]}, nil
		}
		s := fromContext(c)
		if repo != "" {
			s.target = args[0]
		}
		return s, nil
	case cfg.CurrentContext != "":
		c, _ := cfg.Context(cfg.CurrentContext)
		return fromContext(c), nil
	}
	where := "a config file"
	if cfg.Path != "" {
		where = cfg.Path
	}
	return settings{}, fmt.Errorf("%w: expected a registry argument, --context or a current-context in %s", errUsage, where)
}

func unknownContext(cfg *config.Config, name string) error {
	if len(cfg.Contexts) == 0 {
		where := "no config file"
		if cfg.Path != "" {
			where = cfg.Path + " defines none"
		}
		return fmt.Errorf("unknown context %q: %s", name, where)
	}
	names := make([]string, len(cfg.Contexts))
	for i, c := range cfg.Contexts {
		names[i] = c.Name
	}
	return fmt.Errorf("unknown context %q, known are %s", name, strings.Join(names, ", "))
}

// override applies the flags given on the command line.
func (s settings) override(cli settings, set map[string]bool) settings {
	if set["plain-http"] {
		s.plainHTTP = cli.plainHTTP
		if !set["https"] {
			s.https = false
		}
	}
	if set["https"] {
		s.https = cli.https
		if !set["plain-http"] {
			s.plainHTTP = false
		}
	}
	if set["insecure"] {
		s.insecure = cli.insecure
	}
	if set["no-harbor"] {
		s.noHarbor = cli.noHarbor
	}
	v, c := &s.verify, cli.verify
	if set["sigstore-root"] {
		v.trustedRoot, v.rootFrom = c.trustedRoot, c.rootFrom
	}
	if set["key"] {
		v.signer.Keys, v.keysFrom = c.signer.Keys, c.keysFrom
	}
	if set["insecure-ignore-tlog"] {
		v.signer.InsecureIgnoreTlog = c.signer.InsecureIgnoreTlog
	}
	if set["certificate-identity"] || set["certificate-identity-regexp"] ||
		set["certificate-oidc-issuer"] || set["certificate-oidc-issuer-regexp"] {
		v.signer.CertificateIdentity, v.signer.CertificateIdentityRegexp = c.signer.CertificateIdentity, c.signer.CertificateIdentityRegexp
		v.signer.CertificateOIDCIssuer, v.signer.CertificateOIDCIssuerRegexp = c.signer.CertificateOIDCIssuer, c.signer.CertificateOIDCIssuerRegexp
		v.identityFrom = c.identityFrom
	}
	if set["notation-config"] {
		v.notationDir, v.notationFrom = c.notationDir, c.notationFrom
	}
	for _, f := range []string{"sigstore-root", "key", "insecure-ignore-tlog", "certificate-identity",
		"certificate-identity-regexp", "certificate-oidc-issuer", "certificate-oidc-issuer-regexp", "notation-config"} {
		if set[f] {
			// Verification flags turn verification on.
			v.disabled = false
		}
	}
	if set["no-verify"] {
		v.disabled = c.disabled
	}
	if v.disabled {
		v.policies = nil
	}
	return s
}

// connect connects to the registry of s and returns the UI options for it.
func connect(ctx context.Context, s settings) (ui.Options, error) {
	host, repo, ref := config.ParseTarget(s.target)
	plain := s.plainHTTP || (oci.IsLoopbackHost(host) && !s.https)
	client, err := oci.New(host, oci.Options{
		PlainHTTP: plain,
		Insecure:  s.insecure,
		UserAgent: "beagle/" + version,
	})
	if err != nil {
		return ui.Options{}, err
	}
	verifier, err := newVerifier(s.verify, client.Host())
	if err != nil {
		return ui.Options{}, err
	}
	// docker.io/bitnami/ names a namespace (see ParseTarget).
	namespace := ""
	ns, explicit := strings.CutSuffix(repo, "/")
	if explicit {
		namespace, repo = ns, ""
	}
	single := repo != "" && ref == "" && !strings.Contains(repo, "/")
	var gh *ghcr.Client
	var hub *dockerhub.Client
	switch client.Host() {
	case ghcrHost:
		gh = newGitHub(ctx, client)
		// GHCR keeps packages under their owner: ghcr.io/<owner> names a
		// user or organization, not a repository.
		if single {
			namespace, repo = repo, ""
		}
	case dockerHubHost:
		hub = newDockerHub(ctx, client)
		// docker.io/nginx is the official image library/nginx, like for
		// docker pull; a name that is none names a namespace instead.
		if single {
			if ok, err := hub.Exists(ctx, dockerhub.Official+"/"+repo); err == nil && !ok {
				namespace, repo = repo, ""
			}
		}
	default:
		// Elsewhere a namespace is just a repository path.
		if explicit {
			repo, namespace = namespace, ""
		}
	}
	namespace = strings.ToLower(namespace)
	if err := client.Ping(ctx, repo); err != nil {
		if oci.IsUnauthorized(err) {
			return ui.Options{}, fmt.Errorf("%s requires authentication, run 'docker login %s' (or 'oras login') first: %w", host, host, err)
		}
		return ui.Options{}, fmt.Errorf("cannot reach registry %s: %w", host, err)
	}

	var hc *harbor.Client
	if !s.noHarbor && gh == nil && hub == nil {
		hc = detectHarbor(ctx, client)
	}
	opts := ui.Options{
		Client:     client,
		Harbor:     hc,
		Metadata:   selectProvider(hc, gh, hub),
		Verifier:   verifier,
		Version:    version,
		Repository: repo,
		Reference:  ref,
		Namespace:  namespace,
		Context:    s.context,
	}
	switch {
	case gh != nil:
		opts.Lister = gh
	case hub != nil:
		opts.Lister = hub
	}
	return opts, nil
}

// ghcrHost and dockerHubHost are GHCR and Docker Hub, githubAPI and
// dockerHubAPI the APIs that describe them; tests point them at fakes.
var (
	ghcrHost      = ghcr.Host
	githubAPI     = ghcr.DefaultBaseURL
	dockerHubHost = "docker.io"
	dockerHubAPI  = dockerhub.DefaultBaseURL
)

// newDockerHub returns a Docker Hub API client that signs in with the
// credentials of docker login, if any, to show private repositories.
func newDockerHub(ctx context.Context, client *oci.Client) *dockerhub.Client {
	httpClient := client.HTTPClient()
	if client.Insecure() {
		// The credentials go to hub.docker.com with TLS verified.
		httpClient = &http.Client{}
	}
	hub := dockerhub.New(httpClient)
	hub.BaseURL = dockerHubAPI
	hub.UserAgent = "beagle/" + version
	if cred, err := client.Credential(ctx); err == nil && cred.Username != "" && cred.Password != "" {
		hub.SetCredentials(cred.Username, cred.Password)
	}
	return hub
}

// newGitHub returns a client of GitHub's packages API for GHCR with the
// token of docker login ghcr.io, or of GH_TOKEN or GITHUB_TOKEN. Without a
// token it lists nothing, and the UI says how to provide one.
func newGitHub(ctx context.Context, client *oci.Client) *ghcr.Client {
	// A failing credential helper leaves the environment.
	cred, _ := client.Credential(ctx)
	token, source := ghcr.FindToken(cred.Password, os.Getenv)
	// Its own HTTP client: the token goes to api.github.com with full TLS
	// verification, whatever --insecure says about the registry.
	gh := ghcr.New(&http.Client{}, token, source)
	gh.BaseURL = githubAPI
	gh.UserAgent = "beagle/" + version
	return gh
}

// newVerifier sets up signature verification for registry: cosign against
// the Sigstore public-good instance by default or a trusted_root.json if
// given, plus public keys for key-signed signatures, an expected signer for
// keyless ones and policies for some repositories; Notation with a trust
// policy; or not at all.
func newVerifier(s verifySettings, registry string) (*sigverify.Verifier, error) {
	if s.disabled {
		return nil, nil
	}
	opts, err := signerOptions(s.signer, s.keysFrom, s.identityFrom)
	if err != nil {
		return nil, err
	}
	n, err := loadNotation(s.notationDir, s.notationFrom, registry)
	if err != nil {
		return nil, err
	}
	if n != nil {
		opts = append(opts, sigverify.WithNotation(n))
	}
	for i, p := range s.policies {
		in := fmt.Sprintf("%spolicy %d: ", s.policiesFrom, i+1)
		popts, err := signerOptions(p.Signer, in+"keys", in+"certificate identity")
		if err != nil {
			return nil, err
		}
		var patterns []*regexp.Regexp
		for _, r := range p.Repositories {
			re, err := config.Pattern(r)
			if err != nil {
				return nil, fmt.Errorf("%s%w", in, err)
			}
			patterns = append(patterns, re)
		}
		match := func(repo string) bool {
			return slices.ContainsFunc(patterns, func(re *regexp.Regexp) bool { return re.MatchString(repo) })
		}
		opts = append(opts, sigverify.WithRepositoryPolicy(match, popts...))
	}
	if s.trustedRoot != "" {
		v, err := sigverify.NewFromFile(s.trustedRoot, opts...)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.rootFrom, err)
		}
		return v, nil
	}
	return sigverify.NewPublicGood(opts...), nil
}

// loadNotation reads the Notation trust policy in dir, or in notation's own
// configuration if dir is empty. Without a trust policy there it returns nil:
// Notation signatures then stay unverified.
func loadNotation(dir, from, registry string) (*sigverify.Notation, error) {
	if dir != "" {
		n, err := sigverify.LoadNotation(dir, registry)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", from, err)
		}
		return n, nil
	}
	if dir = defaultNotationDir(); dir == "" {
		return nil, nil
	}
	n, err := sigverify.LoadNotation(dir, registry)
	if errors.Is(err, sigverify.ErrNoTrustPolicy) {
		return nil, nil
	}
	return n, err
}

// signerOptions turns the keys and identity of a signer into verifier
// options; keysFrom and identityFrom say where they come from in errors.
func signerOptions(s config.Signer, keysFrom, identityFrom string) ([]sigverify.Option, error) {
	var opts []sigverify.Option
	for _, path := range s.Keys {
		k, err := sigverify.LoadKey(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", keysFrom, err)
		}
		opts = append(opts, sigverify.WithKeys(k))
	}
	if s.InsecureIgnoreTlog {
		opts = append(opts, sigverify.WithoutTlogForKeys())
	}
	if s.IdentitySet() {
		id, err := sigverify.NewIdentity(s.CertificateIdentity, s.CertificateIdentityRegexp,
			s.CertificateOIDCIssuer, s.CertificateOIDCIssuerRegexp)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", identityFrom, err)
		}
		opts = append(opts, sigverify.WithIdentity(id))
	}
	return opts, nil
}

// describeVerification sums up how a context verifies signatures, without
// loading keys or trusted roots.
func describeVerification(c *config.Context) string {
	if c.NoVerify {
		return "off"
	}
	parts := []string{"Sigstore public good"}
	if c.SigstoreRoot != "" {
		parts[0] = filepath.Base(c.SigstoreRoot)
	}
	for _, k := range c.Keys {
		parts = append(parts, "key "+filepath.Base(k))
	}
	switch {
	case c.CertificateIdentity != "":
		parts = append(parts, "signer "+c.CertificateIdentity)
	case c.CertificateIdentityRegexp != "":
		parts = append(parts, "signer ~"+c.CertificateIdentityRegexp)
	}
	switch n := len(c.Policies); n {
	case 0:
	case 1:
		parts = append(parts, "1 repository policy")
	default:
		parts = append(parts, fmt.Sprintf("%d repository policies", n))
	}
	if c.NotationConfig != "" {
		return strings.Join(parts, ", ") + "; Notation " + filepath.Base(c.NotationConfig)
	}
	return strings.Join(parts, ", ")
}

// selectProvider picks the vendor API that adds push/pull times and scan
// results to the tag list, or nil for registries without one.
func selectProvider(hc *harbor.Client, gh *ghcr.Client, hub *dockerhub.Client) meta.Provider {
	switch {
	case hc != nil:
		return hc
	case gh != nil && gh.HasToken():
		return gh
	case hub != nil:
		return hub
	}
	return nil
}

// detectHarbor returns a Harbor API client if the registry is Harbor, and
// nil otherwise. Detection problems are not fatal: beagle then falls back to
// the catalog API.
func detectHarbor(ctx context.Context, client *oci.Client) *harbor.Client {
	cred := func(ctx context.Context) (string, string, error) {
		c, err := client.Credential(ctx)
		return c.Username, c.Password, err
	}
	hc, err := harbor.Detect(ctx, client.BaseURL(), client.HTTPClient(), cred)
	if err != nil {
		return nil
	}
	hc.UserAgent = "beagle/" + version
	return hc
}
