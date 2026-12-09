// Package config reads beagle's configuration file: registry contexts like
// kubeconfig contexts, command aliases and a color skin.
//
// beagle only reads the file; it never writes to it.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// EnvVar names the environment variable with the path of the config file.
const EnvVar = "BEAGLE_CONFIG"

// Config is the configuration file.
type Config struct {
	// CurrentContext is the context beagle starts with when it is given no
	// registry.
	CurrentContext string            `yaml:"current-context"`
	Contexts       []Context         `yaml:"contexts"`
	Aliases        map[string]string `yaml:"aliases"`
	// Skin maps color roles (see SkinRoles) to colors.
	Skin map[string]string `yaml:"skin"`

	// Path is where the configuration was read from; empty without a file.
	Path string `yaml:"-"`
}

// Context is a registry with the settings to use it. The settings are named
// like beagle's flags.
type Context struct {
	Name string `yaml:"name"`
	// Registry is what beagle is started with: a registry, optionally with
	// a repository and a tag or digest to open.
	Registry  string `yaml:"registry"`
	PlainHTTP bool   `yaml:"plain-http"`
	HTTPS     bool   `yaml:"https"`
	Insecure  bool   `yaml:"insecure"`
	NoHarbor  bool   `yaml:"no-harbor"`

	NoVerify     bool   `yaml:"no-verify"`
	SigstoreRoot string `yaml:"sigstore-root"`
	Signer       `yaml:",inline"`
	// NotationConfig is a notation configuration directory with the trust
	// policy and trust store for Notation signatures.
	NotationConfig string `yaml:"notation-config"`
	// Policies trust other signers for some repositories.
	Policies []Policy `yaml:"policies"`
}

// Signer says which cosign signatures to trust: those made with one of the
// keys, and keyless ones from the identity.
type Signer struct {
	Keys                        []string `yaml:"keys"`
	InsecureIgnoreTlog          bool     `yaml:"insecure-ignore-tlog"`
	CertificateIdentity         string   `yaml:"certificate-identity"`
	CertificateIdentityRegexp   string   `yaml:"certificate-identity-regexp"`
	CertificateOIDCIssuer       string   `yaml:"certificate-oidc-issuer"`
	CertificateOIDCIssuerRegexp string   `yaml:"certificate-oidc-issuer-regexp"`
}

// IdentitySet reports whether the signer names an expected identity.
func (s Signer) IdentitySet() bool {
	return s.CertificateIdentity != "" || s.CertificateIdentityRegexp != "" ||
		s.CertificateOIDCIssuer != "" || s.CertificateOIDCIssuerRegexp != ""
}

func (s Signer) set() bool {
	return len(s.Keys) > 0 || s.InsecureIgnoreTlog || s.IdentitySet()
}

// Policy replaces a context's signer for the repositories it matches.
type Policy struct {
	// Repositories are patterns: * matches within a path segment, **
	// across segments.
	Repositories []string `yaml:"repositories"`
	Signer       `yaml:",inline"`
}

// SkinRoles are the color roles a skin can set.
var SkinRoles = []string{
	"frame", "title", "subject", "counter", "logo", "label", "value", "key", "hint", "muted",
	"selection", "selection-text", "crumb", "crumb-current", "error", "info", "warn", "prompt",
}

// DefaultPath returns where beagle looks for its configuration: the file
// named by $BEAGLE_CONFIG, else beagle/config.yaml in $XDG_CONFIG_HOME or
// ~/.config. explicit reports whether the path was asked for and must exist.
func DefaultPath() (path string, explicit bool) {
	if p := os.Getenv(EnvVar); p != "" {
		return p, true
	}
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", false
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "beagle", "config.yaml"), false
}

// Load reads the configuration at path. A missing file is an empty
// configuration unless mustExist is set.
func Load(path string, mustExist bool) (*Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && !mustExist {
		return &Config{}, nil
	}
	if err != nil {
		return nil, err
	}
	c, err := Parse(data, filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Path = path
	return c, nil
}

// Parse parses and checks a configuration. Relative paths in it are taken
// relative to dir.
func Parse(data []byte, dir string) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if err := c.check(dir); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) check(dir string) error {
	seen := map[string]bool{}
	for i := range c.Contexts {
		ctx := &c.Contexts[i]
		if ctx.Name == "" {
			return fmt.Errorf("context %d has no name", i+1)
		}
		if seen[ctx.Name] {
			return fmt.Errorf("context %q is defined twice", ctx.Name)
		}
		seen[ctx.Name] = true
		if err := ctx.check(dir); err != nil {
			return fmt.Errorf("context %q: %w", ctx.Name, err)
		}
	}
	if c.CurrentContext != "" && !seen[c.CurrentContext] {
		return fmt.Errorf("current-context %q is not defined", c.CurrentContext)
	}
	for name, cmd := range c.Aliases {
		if name == "" || strings.ContainsAny(name, " \t") {
			return fmt.Errorf("alias %q: names are single words", name)
		}
		if strings.TrimSpace(cmd) == "" {
			return fmt.Errorf("alias %q has no command", name)
		}
	}
	for role, color := range c.Skin {
		if !slices.Contains(SkinRoles, role) {
			return fmt.Errorf("skin: unknown role %q, known are %s", role, strings.Join(SkinRoles, ", "))
		}
		if !validColor(color) {
			return fmt.Errorf("skin: %s: %q is no color, use 0-255 or #rrggbb", role, color)
		}
	}
	return nil
}

func (ctx *Context) check(dir string) error {
	if strings.TrimSpace(ctx.Registry) == "" {
		return errors.New("no registry")
	}
	if ctx.PlainHTTP && ctx.HTTPS {
		return errors.New("plain-http and https exclude each other")
	}
	if ctx.NoVerify && (ctx.SigstoreRoot != "" || ctx.Signer.set() || len(ctx.Policies) > 0 || ctx.NotationConfig != "") {
		return errors.New("no-verify excludes the other verification settings")
	}
	ctx.SigstoreRoot = resolve(dir, ctx.SigstoreRoot)
	ctx.NotationConfig = resolve(dir, ctx.NotationConfig)
	if err := ctx.Signer.check(dir); err != nil {
		return err
	}
	for i := range ctx.Policies {
		p := &ctx.Policies[i]
		if len(p.Repositories) == 0 {
			return fmt.Errorf("policy %d matches no repositories", i+1)
		}
		for _, r := range p.Repositories {
			if _, err := Pattern(r); err != nil {
				return fmt.Errorf("policy %d: %w", i+1, err)
			}
		}
		if !p.Signer.set() {
			return fmt.Errorf("policy %d sets neither keys nor a certificate identity", i+1)
		}
		if err := p.Signer.check(dir); err != nil {
			return fmt.Errorf("policy %d: %w", i+1, err)
		}
	}
	return nil
}

func (s *Signer) check(dir string) error {
	for i, k := range s.Keys {
		s.Keys[i] = resolve(dir, k)
	}
	for _, re := range []string{s.CertificateIdentityRegexp, s.CertificateOIDCIssuerRegexp} {
		if _, err := regexp.Compile(re); err != nil {
			return err
		}
	}
	return nil
}

// resolve expands ~ and makes a relative path relative to dir.
func resolve(dir, path string) string {
	switch {
	case path == "":
		return ""
	case path == "~" || strings.HasPrefix(path, "~/"):
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[1:])
		}
	case !filepath.IsAbs(path):
		return filepath.Join(dir, path)
	}
	return path
}

func validColor(s string) bool {
	if n, err := strconv.Atoi(s); err == nil {
		return n >= 0 && n <= 255
	}
	return regexp.MustCompile(`^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`).MatchString(s)
}

// Context returns the context with this name.
func (c *Config) Context(name string) (*Context, bool) {
	for i := range c.Contexts {
		if c.Contexts[i].Name == name {
			return &c.Contexts[i], true
		}
	}
	return nil, false
}

// ForRegistry returns the first context for the registry host, which gives
// its settings to a registry beagle is started with.
func (c *Config) ForRegistry(host string) (*Context, bool) {
	host = canonicalHost(host)
	for i := range c.Contexts {
		if h, _, _ := ParseTarget(c.Contexts[i].Registry); strings.EqualFold(h, host) {
			return &c.Contexts[i], true
		}
	}
	return nil, false
}

// dockerHub is the name beagle uses for Docker Hub's registry, like docker
// pull does.
const dockerHub = "docker.io"

// dockerHubAliases are other names people use for Docker Hub's registry: its
// API endpoints and the website, whose repository URLs ParseTarget reads.
var dockerHubAliases = map[string]bool{
	"index.docker.io":         true,
	"registry-1.docker.io":    true,
	"registry.hub.docker.com": true,
	"hub.docker.com":          true,
}

// canonicalHost folds the names of Docker Hub's registry into docker.io.
func canonicalHost(host string) string {
	if dockerHubAliases[strings.ToLower(host)] {
		return dockerHub
	}
	return host
}

// hubWebPath turns the path of a Docker Hub website URL into a repository
// reference: _/nginx (official images), r/bitnami/redis, both with /tags
// and a query, and layers/library/nginx/1.27/images/sha256-<hex> (one
// platform image). A user or organization page (u/bitnami, orgs/bitnami)
// names its namespace (bitnami/). Other paths stay as they are.
func hubWebPath(path string) string {
	path, _, _ = strings.Cut(path, "?")
	path, _, _ = strings.Cut(path, "#")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case parts[0] == "_" && len(parts) >= 2:
		return "library/" + parts[1]
	case parts[0] == "r" && len(parts) >= 3:
		return parts[1] + "/" + parts[2]
	case (parts[0] == "u" || parts[0] == "orgs") && len(parts) >= 2 && parts[1] != "":
		return parts[1] + "/"
	case parts[0] == "u" || parts[0] == "orgs":
		return ""
	case parts[0] == "layers" && len(parts) >= 4:
		ref := ":" + parts[3]
		if len(parts) >= 6 && parts[4] == "images" && strings.HasPrefix(parts[5], "sha256-") {
			ref = "@sha256:" + strings.TrimPrefix(parts[5], "sha256-")
		}
		return parts[1] + "/" + parts[2] + ref
	}
	return path
}

// githubWebPath turns the path of a GitHub package page into a ghcr.io
// repository reference: orgs/acme/packages/container/package/app (or
// users/...), the version page orgs/acme/packages/container/app/123 and
// acme/repo/pkgs/container/app, with a ?tag= query as the tag. Nested
// names come escaped (tools%2Fcli). The package list of an organization
// or user (orgs/acme/packages, acme?tab=packages) names the namespace
// (acme/). ok is false for other GitHub pages.
func githubWebPath(path string) (ref string, ok bool) {
	path, _, _ = strings.Cut(path, "#")
	path, rawQuery, _ := strings.Cut(path, "?")
	query, _ := url.ParseQuery(rawQuery)
	parts := strings.Split(strings.Trim(path, "/"), "/")
	account := len(parts) >= 2 && (parts[0] == "orgs" || parts[0] == "users")
	var owner, name string
	switch {
	case account && len(parts) >= 6 && parts[2] == "packages" && parts[3] == "container" && parts[4] == "package":
		owner, name = parts[1], parts[5]
	case account && len(parts) >= 5 && parts[2] == "packages" && parts[3] == "container":
		owner, name = parts[1], parts[4]
	case !account && len(parts) >= 5 && parts[2] == "pkgs" && parts[3] == "container":
		owner, name = parts[0], parts[4]
	case account && len(parts) == 3 && parts[2] == "packages":
		return strings.ToLower(parts[1]) + "/", true
	case len(parts) == 1 && parts[0] != "" && query.Get("tab") == "packages":
		return strings.ToLower(parts[0]) + "/", true
	default:
		return "", false
	}
	name, err := url.PathUnescape(name)
	if err != nil || name == "" {
		return "", false
	}
	ref = strings.ToLower(owner) + "/" + name
	if tag := query.Get("tag"); tag != "" {
		ref += ":" + tag
	}
	return ref, true
}

// ParseTarget splits "host/repo:tag" or "host/repo@digest" into its parts.
// The repository and reference are optional. A repository of one segment
// with a slash after it (docker.io/bitnami/) names a namespace, a user or
// organization whose repositories to list; repo keeps the slash. Docker Hub
// goes by docker.io under any of its names, and a URL of its website
// (hub.docker.com/_/nginx, hub.docker.com/u/bitnami) names the repository or
// namespace it shows. A GitHub package page names a ghcr.io repository, the
// package list of an organization or user its namespace.
func ParseTarget(s string) (host, repo, ref string) {
	s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "https://"), "http://")
	host, rest, _ := strings.Cut(s, "/")
	if strings.EqualFold(host, "hub.docker.com") {
		rest = hubWebPath(rest)
	}
	if strings.EqualFold(host, "github.com") || strings.EqualFold(host, "www.github.com") {
		if path, ok := githubWebPath(rest); ok {
			host, rest = "ghcr.io", path
		}
	}
	namespace := strings.HasSuffix(rest, "/")
	rest = strings.TrimRight(rest, "/")
	if namespace && rest != "" && !strings.ContainsAny(rest, "/@:") {
		rest += "/"
	}
	host = canonicalHost(host)
	if rest == "" {
		return host, "", ""
	}
	if i := strings.Index(rest, "@"); i >= 0 {
		return host, rest[:i], rest[i+1:]
	}
	if i := strings.LastIndex(rest, ":"); i > strings.LastIndex(rest, "/") {
		return host, rest[:i], rest[i+1:]
	}
	return host, rest, ""
}

// Pattern compiles a repository pattern: * matches within a path segment,
// ** across segments, ? one character.
func Pattern(p string) (*regexp.Regexp, error) {
	if strings.TrimSpace(p) == "" {
		return nil, errors.New("empty repository pattern")
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(p); i++ {
		switch {
		case strings.HasPrefix(p[i:], "**"):
			b.WriteString(".*")
			i++
		case p[i] == '*':
			b.WriteString("[^/]*")
		case p[i] == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}
