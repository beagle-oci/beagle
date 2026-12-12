package main

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/config"
	"github.com/beagle-oci/beagle/internal/dockerhub"
	"github.com/beagle-oci/beagle/internal/ghcr"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
	"github.com/beagle-oci/beagle/internal/sigverify/sigtest"
	"github.com/beagle-oci/beagle/internal/ui"
)

// isolate keeps tests away from the developer's Docker credentials and
// beagle config.
func isolate(t *testing.T) {
	t.Helper()
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	t.Setenv("GH_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "")
	isolateConfig(t)
}

func isolateConfig(t *testing.T) {
	t.Helper()
	t.Setenv(config.EnvVar, "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	// notation's configuration is not under XDG_CONFIG_HOME on macOS.
	notationDir := t.TempDir()
	old := defaultNotationDir
	defaultNotationDir = func() string { return notationDir }
	t.Cleanup(func() { defaultNotationDir = old })
}

func runSetup(t *testing.T, args ...string) (ui.Options, string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	opts, err := setup(args, &stdout, &stderr)
	return opts, stdout.String(), stderr.String(), err
}

func TestSetupVersionAndHelp(t *testing.T) {
	isolate(t)
	_, out, _, err := runSetup(t, "--version")
	if !errors.Is(err, errDone) || !strings.Contains(out, "beagle dev") {
		t.Fatalf("--version: err=%v out=%q", err, out)
	}
	_, _, errOut, err := runSetup(t, "-h")
	if !errors.Is(err, errDone) || !strings.Contains(errOut, "Usage:") || !strings.Contains(errOut, "-no-harbor") {
		t.Fatalf("-h: err=%v stderr=%q", err, errOut)
	}
	if _, _, _, err := runSetup(t, "--bogus"); err == nil {
		t.Fatal("unknown flags must fail")
	}
	if _, _, errOut, err := runSetup(t); err == nil || !strings.Contains(errOut, "Usage:") {
		t.Fatalf("missing argument: err=%v", err)
	}
}

func TestSetupGenericRegistry(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	ocitest.Seed(r)
	host := r.Start(t)

	opts, _, _, err := runSetup(t, host+"/demo/app:v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if opts.Repository != "demo/app" || opts.Reference != "v1.0.0" {
		t.Fatalf("target = %q %q", opts.Repository, opts.Reference)
	}
	if !opts.Client.PlainHTTP() {
		t.Fatal("localhost registries should default to plain HTTP")
	}
	if opts.Harbor != nil || opts.Metadata != nil {
		t.Fatalf("a plain registry has no vendor API: %+v", opts)
	}
}

func TestSetupHarbor(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	r.Harbor = &ocitest.HarborAPI{Version: "v2.12.2"}
	ocitest.Seed(r)
	host := r.Start(t)

	opts, _, _, err := runSetup(t, host)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Harbor == nil || opts.Metadata == nil || opts.Metadata.Name() != "harbor" {
		t.Fatalf("Harbor not detected: %+v", opts)
	}

	// Flags may also follow the target.
	opts, _, _, err = runSetup(t, host, "--no-harbor")
	if err != nil {
		t.Fatal(err)
	}
	if opts.Harbor != nil || opts.Metadata != nil {
		t.Fatalf("--no-harbor should disable the Harbor API: %+v", opts)
	}
}

func TestSetupErrors(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	r.Username, r.Password = "andreas", "secret"
	host := r.Start(t)

	_, _, _, err := runSetup(t, host)
	if err == nil || !strings.Contains(err.Error(), "requires authentication") || !strings.Contains(err.Error(), "docker login "+host) {
		t.Fatalf("expected an authentication hint, got %v", err)
	}

	// --https against a plain HTTP server fails the TLS handshake.
	open := ocitest.New().Start(t)
	if _, _, _, err := runSetup(t, "--https", open); err == nil || !strings.Contains(err.Error(), "cannot reach registry") {
		t.Fatalf("expected a connection error with --https, got %v", err)
	}

	if _, _, _, err := runSetup(t, "Not A Host"); err == nil {
		t.Fatal("invalid registry names must fail")
	}
}

func TestModuleVersion(t *testing.T) {
	for _, tc := range []struct {
		info *debug.BuildInfo
		ok   bool
		want string
	}{
		{&debug.BuildInfo{Main: debug.Module{Version: "v0.13.0"}}, true, "v0.13.0"},
		{&debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, true, ""},
		{nil, false, ""},
	} {
		if got := moduleVersion(tc.info, tc.ok); got != tc.want {
			t.Errorf("moduleVersion(%+v) = %q, want %q", tc.info, got, tc.want)
		}
	}
}

func TestSelectProvider(t *testing.T) {
	if p := selectProvider(nil, nil, dockerhub.New(nil)); p == nil || p.Name() != "docker-hub" {
		t.Fatalf("docker.io should use the Docker Hub API, got %v", p)
	}
	if p := selectProvider(nil, ghcr.New(nil, "", ""), nil); p != nil {
		t.Fatalf("ghcr.io without a token has no provider, got %s", p.Name())
	}
	if p := selectProvider(nil, ghcr.New(nil, "ghp_x", "GH_TOKEN"), nil); p == nil || p.Name() != "GitHub" {
		t.Fatalf("ghcr.io with a token should use the GitHub API, got %v", p)
	}
	if p := selectProvider(nil, nil, nil); p != nil {
		t.Fatalf("no vendor API, got %s", p.Name())
	}
}

// TestSetupDockerHub runs against a registry and Docker Hub API that stand
// in for docker.io and hub.docker.com.
func TestSetupDockerHub(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest}
	m.SchemaVersion = 2
	for _, repo := range []string{"library/nginx", "bitnami/redis", "andreas/tool"} {
		r.PushManifest(repo, "latest", ocispec.MediaTypeImageManifest, m)
	}
	host := r.Start(t)
	hub := &ocitest.Hub{Registry: r, Username: "andreas", Secret: "dckr_pat_x", Private: []string{"andreas/tool"}}
	api := hub.Start(t)
	oldHost, oldAPI := dockerHubHost, dockerHubAPI
	dockerHubHost, dockerHubAPI = host, api
	t.Cleanup(func() { dockerHubHost, dockerHubAPI = oldHost, oldAPI })

	for target, want := range map[string][2]string{
		host + "/nginx":         {"", "nginx"},         // an official image
		host + "/Bitnami":       {"bitnami", ""},       // a namespace
		host + "/bitnami/":      {"bitnami", ""},       // named as one
		host + "/nginx/":        {"nginx", ""},         // even if an image has its name
		host + "/bitnami/redis": {"", "bitnami/redis"}, // a repository
		host + "/nothing:1.0":   {"", "nothing"},       // with a tag, a repository
	} {
		opts, _, _, err := runSetup(t, target)
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		if opts.Namespace != want[0] || opts.Repository != want[1] || opts.Lister == nil || opts.Metadata == nil || opts.Metadata.Name() != "docker-hub" || opts.Harbor != nil {
			t.Errorf("%s: namespace %q, repository %q, %+v", target, opts.Namespace, opts.Repository, opts)
		}
	}

	// Signed in with the credentials of docker login.
	dir := t.TempDir()
	auth := base64.StdEncoding.EncodeToString([]byte("andreas:dckr_pat_x"))
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(fmt.Sprintf(`{"auths":{%q:{"auth":%q}}}`, host, auth)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", dir)
	opts, _, _, err := runSetup(t, host)
	if err != nil {
		t.Fatal(err)
	}
	ns, _ := opts.Lister.DefaultNamespace(context.Background())
	repos, err := opts.Lister.Repositories(context.Background(), ns)
	if ns != "andreas" || err != nil || len(repos) != 1 || repos[0].Visibility != "private" {
		t.Fatalf("own namespace %q: %+v, %v", ns, repos, err)
	}
	if _, status := opts.Lister.About(); status != "API signed in (docker login)" {
		t.Errorf("status %q", status)
	}

	// Elsewhere a namespace is a repository path.
	dockerHubHost = "docker.example"
	if opts, _, _, err := runSetup(t, host+"/bitnami/"); err != nil || opts.Repository != "bitnami" || opts.Namespace != "" || opts.Lister != nil {
		t.Fatalf("other registry: %+v, %v", opts, err)
	}
}

// TestSetupGHCR runs against a registry and GitHub API that stand in for
// ghcr.io and api.github.com.
func TestSetupGHCR(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	ocitest.Seed(r)
	host := r.Start(t)
	g := &ocitest.GitHub{Registry: r, Token: "ghp_docker", Login: "andreas", Orgs: []string{"demo"}}
	api := g.Start(t)
	oldHost, oldAPI := ghcrHost, githubAPI
	ghcrHost, githubAPI = host, api
	t.Cleanup(func() { ghcrHost, githubAPI = oldHost, oldAPI })

	// Without a token: the namespace view explains how to get one.
	opts, _, _, err := runSetup(t, host+"/Demo")
	if err != nil {
		t.Fatal(err)
	}
	if opts.Namespace != "demo" || opts.Repository != "" || opts.Lister == nil || opts.Metadata != nil || opts.Harbor != nil {
		t.Fatalf("owner without token: %+v", opts)
	}
	if _, status := opts.Lister.About(); status != "no token, packages not listed" {
		t.Errorf("status %q", status)
	}

	// The token of docker login ghcr.io.
	dir := t.TempDir()
	auth := base64.StdEncoding.EncodeToString([]byte("andreas:ghp_docker"))
	cfg := fmt.Sprintf(`{"auths":{%q:{"auth":%q}}}`, host, auth)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", dir)
	opts, _, _, err = runSetup(t, host+"/demo/app:v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if opts.Namespace != "" || opts.Repository != "demo/app" || opts.Reference != "v1.0.0" || opts.Metadata == nil || opts.Metadata.Name() != "GitHub" {
		t.Fatalf("repository with token: %+v", opts)
	}
	if _, status := opts.Lister.About(); status != "packages API (token from docker login)" {
		t.Errorf("status %q", status)
	}
	repos, err := opts.Lister.Repositories(context.Background(), "demo")
	if err != nil || len(repos) != 2 {
		t.Fatalf("repositories: %+v, %v", repos, err)
	}

	// Other registries have no GitHub API, and one path segment names a
	// repository there.
	ghcrHost = "ghcr.example"
	if opts, _, _, err = runSetup(t, host+"/demo"); err != nil || opts.Lister != nil || opts.Repository != "demo" {
		t.Fatalf("other registry: %+v, %v", opts, err)
	}
}

func TestSetupWithCredentials(t *testing.T) {
	r := ocitest.New()
	r.Username, r.Password = "andreas", "secret"
	ocitest.Seed(r)
	host := r.Start(t)

	// A Docker config with credentials for the registry, like docker login.
	dir := t.TempDir()
	auth := base64.StdEncoding.EncodeToString([]byte("andreas:secret"))
	cfg := fmt.Sprintf(`{"auths":{%q:{"auth":%q}}}`, host, auth)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", dir)
	isolateConfig(t)

	opts, _, _, err := runSetup(t, host+"/demo/app")
	if err != nil {
		t.Fatalf("stored credentials should be used: %v", err)
	}
	if opts.Client.AuthSource() != "docker credentials" {
		t.Fatalf("auth source = %q", opts.Client.AuthSource())
	}
}

func TestSetupVerification(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	ocitest.Seed(r)
	host := r.Start(t)

	opts, _, _, err := runSetup(t, host)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Verifier == nil || opts.Verifier.Source() != "Sigstore public good" {
		t.Fatalf("default verifier = %+v", opts.Verifier)
	}

	opts, _, _, err = runSetup(t, "--no-verify", host)
	if err != nil || opts.Verifier != nil {
		t.Fatalf("--no-verify: err=%v verifier=%v", err, opts.Verifier)
	}

	s, err := sigtest.New()
	if err != nil {
		t.Fatal(err)
	}
	rootJSON, err := s.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "trusted_root.json")
	if err := os.WriteFile(path, rootJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	opts, _, _, err = runSetup(t, "--sigstore-root", path, host)
	if err != nil || opts.Verifier == nil || opts.Verifier.Source() != "trusted_root.json" {
		t.Fatalf("--sigstore-root: err=%v verifier=%v", err, opts.Verifier)
	}

	if _, _, _, err := runSetup(t, "--sigstore-root", filepath.Join(t.TempDir(), "missing.json"), host); err == nil {
		t.Fatal("a missing trusted root should fail")
	}
	if _, _, _, err := runSetup(t, "--no-verify", "--sigstore-root", path, host); err == nil || !strings.Contains(err.Error(), "--no-verify excludes") {
		t.Fatalf("conflicting flags: %v", err)
	}

	kp, err := sigtest.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "cosign.pub")
	if err := os.WriteFile(keyPath, kp.PublicPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	opts, _, _, err = runSetup(t, "--key", keyPath, "--key", keyPath, "--insecure-ignore-tlog", host)
	if err != nil || opts.Verifier.Source() != "Sigstore public good, key cosign.pub, cosign.pub" {
		t.Fatalf("--key: err=%v source=%q", err, opts.Verifier.Source())
	}
	opts, _, _, err = runSetup(t, "--sigstore-root", path, "--key", keyPath, host)
	if err != nil || opts.Verifier.Source() != "trusted_root.json, key cosign.pub" {
		t.Fatalf("--sigstore-root with --key: err=%v", err)
	}
	if _, _, _, err := runSetup(t, "--key", filepath.Join(t.TempDir(), "missing.pub"), host); err == nil || !strings.Contains(err.Error(), "--key") {
		t.Fatalf("missing key: %v", err)
	}
	if _, _, _, err := runSetup(t, "--no-verify", "--key", keyPath, host); err == nil {
		t.Fatal("--no-verify with --key should fail")
	}

	opts, _, _, err = runSetup(t, "--certificate-identity-regexp", "^https://github.com/beagle-oci/",
		"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", host)
	if err != nil || !strings.Contains(opts.Verifier.Source(), "signer ~^https://github.com/beagle-oci/ (https://token.actions.githubusercontent.com)") {
		t.Fatalf("identity flags: err=%v", err)
	}
	for _, args := range [][]string{
		{"--certificate-identity", "release@example.com"},
		{"--certificate-oidc-issuer", "https://accounts.google.com"},
		{"--certificate-identity-regexp", "(", "--certificate-oidc-issuer", "x"},
	} {
		if _, _, _, err := runSetup(t, append(args, host)...); err == nil || !strings.Contains(err.Error(), "--certificate-identity") {
			t.Errorf("%v: err=%v", args, err)
		}
	}
	if _, _, _, err := runSetup(t, "--no-verify", "--certificate-identity", "a", "--certificate-oidc-issuer", "b", host); err == nil {
		t.Error("--no-verify with an identity should fail")
	}
}

func TestChooseSettingsDockerHub(t *testing.T) {
	cfg := &config.Config{Contexts: []config.Context{{Name: "hub", Registry: "docker.io", NoVerify: true}, {Name: "local", Registry: "localhost:5050"}}}
	for _, c := range []struct {
		context, arg, target string
	}{
		{"hub", "library/nginx", "docker.io/library/nginx"},
		{"hub", "docker.io/library/nginx", "docker.io/library/nginx"},
		{"hub", "index.docker.io/library/nginx", "index.docker.io/library/nginx"},
		{"hub", "https://hub.docker.com/_/nginx", "https://hub.docker.com/_/nginx"},
		{"local", "LOCALHOST:5050/demo/app", "LOCALHOST:5050/demo/app"},
		{"", "https://hub.docker.com/r/bitnami/redis", "https://hub.docker.com/r/bitnami/redis"},
	} {
		var args []string
		if c.arg != "" {
			args = []string{c.arg}
		}
		s, err := chooseSettings(cfg, c.context, args)
		if err != nil || s.target != c.target {
			t.Errorf("--context %q %s: target %q, err %v", c.context, c.arg, s.target, err)
		}
		if host, _, _ := config.ParseTarget(s.target); c.context == "hub" && host != "docker.io" {
			t.Errorf("%s: host %q", c.arg, host)
		}
	}
	// A website URL takes the settings of the docker.io context.
	if s, _ := chooseSettings(cfg, "", []string{"https://hub.docker.com/r/bitnami/redis"}); !s.verify.disabled {
		t.Error("the docker.io context does not apply to a hub.docker.com URL")
	}
}

func TestSetupNotation(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	ocitest.Seed(r)
	host := r.Start(t)

	ca, err := sigtest.NewNotation("demo", pkix.Name{CommonName: "release", Organization: []string{"beagle.example"}, Province: []string{"WA"}, Country: []string{"US"}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	policy := []sigtest.TrustPolicy{{Name: "demo", RegistryScopes: []string{host + "/demo/app"}, Level: "strict", Stores: []string{"ca:demo"}}}
	if err := sigtest.WriteNotationConfig(dir, policy, ca); err != nil {
		t.Fatal(err)
	}
	opts, _, _, err := runSetup(t, "--notation-config", dir, host)
	if err != nil || opts.Verifier.Source() != "Sigstore public good; Notation trust policy demo" {
		t.Fatalf("--notation-config: err=%v", err)
	}
	if _, _, _, err := runSetup(t, "--notation-config", t.TempDir(), host); err == nil || !strings.Contains(err.Error(), "--notation-config: no Notation trust policy") {
		t.Fatalf("no trust policy: %v", err)
	}
	if _, _, _, err := runSetup(t, "--no-verify", "--notation-config", dir, host); err == nil {
		t.Fatal("--no-verify with --notation-config should fail")
	}

	// A context names it relative to the config file; the flag wins.
	cfgDir := t.TempDir()
	if err := sigtest.WriteNotationConfig(filepath.Join(cfgDir, "notation"), policy, ca); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(path, []byte("contexts: [{name: n, registry: "+host+", notation-config: notation}]"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts, _, _, err = runSetup(t, "--config", path, "--context", "n")
	if err != nil || !strings.HasSuffix(opts.Verifier.Source(), "; Notation trust policy demo") || opts.Contexts[0].Signatures != "Sigstore public good; Notation notation" {
		t.Fatalf("context: err=%v %+v", err, opts.Contexts)
	}
	if _, _, _, err := runSetup(t, "--config", path, "--context", "n", "--notation-config", t.TempDir()); err == nil {
		t.Fatal("--notation-config overrides the context")
	}

	// notation's own configuration, if it has a trust policy.
	if err := sigtest.WriteNotationConfig(defaultNotationDir(), policy, ca); err != nil {
		t.Fatal(err)
	}
	opts, _, _, err = runSetup(t, host)
	if err != nil || opts.Verifier.Source() != "Sigstore public good; Notation trust policy demo" {
		t.Fatalf("default notation config: err=%v", err)
	}
	if opts, _, _, err = runSetup(t, "--no-verify", host); err != nil || opts.Verifier != nil {
		t.Fatalf("--no-verify: %v", err)
	}
	if err := os.WriteFile(filepath.Join(defaultNotationDir(), "trustpolicy.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := runSetup(t, host); err == nil || !strings.Contains(err.Error(), defaultNotationDir()) {
		t.Fatalf("a broken trust policy should fail: %v", err)
	}
}

// writeConfig writes a config file and the trusted root and key it names.
func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	s, err := sigtest.New()
	if err != nil {
		t.Fatal(err)
	}
	rootJSON, err := s.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	kp, err := sigtest.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"trusted_root.json": rootJSON, "cosign.pub": kp.PublicPEM, "config.yaml": []byte(content)} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "config.yaml")
}

func TestSetupContexts(t *testing.T) {
	isolate(t)
	plain := ocitest.New()
	ocitest.Seed(plain)
	one := plain.Start(t)
	hr := ocitest.New()
	hr.Harbor = &ocitest.HarborAPI{Version: "v2.12.2"}
	ocitest.Seed(hr)
	two := hr.Start(t)

	path := writeConfig(t, fmt.Sprintf(`
current-context: one
contexts:
  - name: one
    registry: %s/demo/app:v1.0.0
    no-verify: true
  - name: two
    registry: %s
    no-harbor: true
    sigstore-root: trusted_root.json
    keys: [cosign.pub]
    policies:
      - repositories: ["demo/*"]
        certificate-identity: release@example.com
        certificate-oidc-issuer: https://issuer.example.com
aliases:
  app: open demo/app:v1.0.0
skin:
  value: "#1e1e1e"
`, one, two))

	opts, _, _, err := runSetup(t, "--config", path)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Context != "one" || opts.Repository != "demo/app" || opts.Reference != "v1.0.0" || opts.Verifier != nil {
		t.Fatalf("current context: %+v", opts)
	}
	if opts.ConfigPath != path || opts.Aliases["app"] != "open demo/app:v1.0.0" || opts.Skin["value"] != "#1e1e1e" {
		t.Errorf("config passed on: %q %v %v", opts.ConfigPath, opts.Aliases, opts.Skin)
	}
	want := []ui.ContextInfo{
		{Name: "one", Registry: one + "/demo/app:v1.0.0", Signatures: "off"},
		{Name: "two", Registry: two, Signatures: "trusted_root.json, key cosign.pub, 1 repository policy"},
	}
	if fmt.Sprint(opts.Contexts) != fmt.Sprint(want) {
		t.Errorf("contexts %+v", opts.Contexts)
	}

	t.Setenv(config.EnvVar, path)
	opts, _, _, err = runSetup(t, "--context", "two")
	if err != nil {
		t.Fatal(err)
	}
	if opts.Context != "two" || opts.Harbor != nil || opts.Repository != "" ||
		opts.Verifier.Source() != "trusted_root.json, key cosign.pub, 1 repository policy" {
		t.Fatalf("context two: %+v %q", opts, opts.Verifier.Source())
	}
	for _, arg := range []string{"demo/app:v1", two + "/demo/app:v1"} {
		opts, _, _, err = runSetup(t, "--context", "two", arg)
		if err != nil || opts.Repository != "demo/app" || opts.Reference != "v1" {
			t.Errorf("--context two %s: %v %q %q", arg, err, opts.Repository, opts.Reference)
		}
	}

	// A registry argument takes the settings of its context.
	opts, _, _, err = runSetup(t, two)
	if err != nil || opts.Context != "two" || opts.Harbor != nil {
		t.Fatalf("registry of context two: %v %+v", err, opts)
	}
	opts, _, _, err = runSetup(t, one)
	if err != nil || opts.Context != "one" || opts.Repository != "demo/app" || opts.Reference != "v1.0.0" {
		t.Fatalf("registry of context one keeps its start: %v %+v", err, opts)
	}
	opts, _, _, err = runSetup(t, one+"/other")
	if err != nil || opts.Repository != "other" || opts.Reference != "" {
		t.Fatalf("a repository argument wins: %v %+v", err, opts)
	}

	// Flags override the context.
	keyPath := filepath.Join(filepath.Dir(path), "cosign.pub")
	opts, _, _, err = runSetup(t, "--context", "one", "--key", keyPath)
	if err != nil || opts.Verifier == nil || opts.Verifier.Source() != "Sigstore public good, key cosign.pub" {
		t.Fatalf("--key turns verification on: %v", err)
	}
	opts, _, _, err = runSetup(t, "--context", "two", "--no-verify")
	if err != nil || opts.Verifier != nil {
		t.Fatalf("--no-verify: %v", err)
	}
	opts, _, _, err = runSetup(t, "--context", "two", "--no-harbor=false",
		"--certificate-identity", "ci@example.com", "--certificate-oidc-issuer", "https://ci.example.com")
	if err != nil || opts.Harbor == nil || !strings.Contains(opts.Verifier.Source(), "signer ci@example.com (https://ci.example.com)") {
		t.Fatalf("identity and Harbor flags: %v %+v", err, opts)
	}

	// :ctx connects with the context's own settings.
	opts, _, _, err = runSetup(t, "--context", "one", "--key", keyPath)
	if err != nil {
		t.Fatal(err)
	}
	switched, err := opts.Switch(context.Background(), "two")
	if err != nil || switched.Context != "two" || switched.Harbor != nil || switched.Verifier == nil {
		t.Fatalf("switch: %v %+v", err, switched)
	}
	if _, err := opts.Switch(context.Background(), "nope"); err == nil {
		t.Error("switching to an unknown context")
	}
}

func TestSetupContextErrors(t *testing.T) {
	isolate(t)
	host := ocitest.New().Start(t)
	for _, c := range []struct {
		config string
		args   []string
		want   string
	}{
		{"", []string{"--context", "x"}, `unknown context "x": no config file`},
		{"aliases: {a: repos}", []string{"--context", "x"}, "defines none"},
		{"contexts: [{name: a, registry: r}, {name: b, registry: s}]", []string{"--context", "x"}, `unknown context "x", known are a, b`},
		{"contexts: [{name: a}]", []string{host}, `context "a": no registry`},
		{"", []string{"a", "b"}, "expected one registry argument, got 2"},
		{"contexts: [{name: a, registry: r}]", nil, "expected a registry argument, --context or a current-context in "},
		{fmt.Sprintf("contexts: [{name: a, registry: %s, keys: [missing.pub]}]", host), []string{host}, `context "a": keys: `},
		{fmt.Sprintf("contexts: [{name: a, registry: %s, sigstore-root: missing.json}]", host), []string{host}, `context "a": sigstore-root: `},
		{fmt.Sprintf("contexts: [{name: a, registry: %s, certificate-identity: x}]", host), []string{host}, `context "a": certificate-identity(-regexp)`},
		{fmt.Sprintf("contexts: [{name: a, registry: %s, policies: [{repositories: [r], keys: [missing.pub]}]}]", host), []string{host}, `context "a": policy 1: keys: `},
		{fmt.Sprintf("contexts: [{name: a, registry: %s, policies: [{repositories: [r], certificate-identity: x}]}]", host), []string{host}, `context "a": policy 1: certificate identity: `},
	} {
		args := c.args
		if c.config != "" {
			args = append([]string{"--config", writeConfig(t, c.config)}, args...)
		}
		if _, _, _, err := runSetup(t, args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %v: %v, want %q", c.config, c.args, err, c.want)
		}
	}
	if _, _, _, err := runSetup(t, "--config", filepath.Join(t.TempDir(), "missing.yaml"), host); err == nil {
		t.Error("a missing config file that was asked for")
	}
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	if opts, _, _, err := runSetup(t, host); err != nil || opts.ConfigPath != "" {
		t.Errorf("no home, no config: %v", err)
	}
}

func TestOverride(t *testing.T) {
	ctx := settings{plainHTTP: true, insecure: true, noHarbor: true}
	cli := settings{https: true}
	got := ctx.override(cli, map[string]bool{"https": true, "insecure": true})
	if !got.https || got.plainHTTP || got.insecure || !got.noHarbor {
		t.Errorf("--https: %+v", got)
	}
	got = settings{https: true}.override(settings{plainHTTP: true}, map[string]bool{"plain-http": true})
	if got.https || !got.plainHTTP {
		t.Errorf("--plain-http: %+v", got)
	}
	got = settings{verify: verifySettings{policies: []config.Policy{{}}}}.override(settings{verify: verifySettings{disabled: true}}, map[string]bool{"no-verify": true})
	if !got.verify.disabled || got.verify.policies != nil {
		t.Errorf("--no-verify drops the policies: %+v", got.verify)
	}
}

func TestDescribeVerification(t *testing.T) {
	for want, c := range map[string]config.Context{
		"off":                  {NoVerify: true},
		"Sigstore public good": {},
		"Sigstore public good, signer ~^https://github.com/, 2 repository policies": {
			Signer:   config.Signer{CertificateIdentityRegexp: "^https://github.com/"},
			Policies: []config.Policy{{}, {}},
		},
		"root.json, key a.pub, signer x":          {SigstoreRoot: "/etc/root.json", Signer: config.Signer{Keys: []string{"/k/a.pub"}, CertificateIdentity: "x"}},
		"Sigstore public good; Notation notation": {NotationConfig: "/home/me/.config/notation"},
	} {
		if got := describeVerification(&c); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
