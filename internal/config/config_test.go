package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const example = `
current-context: prod
contexts:
  - name: prod
    registry: https://harbor.example.com/
    certificate-identity-regexp: ^https://github.com/my-org/
    certificate-oidc-issuer: https://token.actions.githubusercontent.com
    policies:
      - repositories: ["library/*", "team-a/**"]
        keys: [keys/library.pub, ~/keys/team-a.pub, /etc/beagle/b.pub]
  - name: hub
    registry: index.docker.io/library/nginx:1.27
    no-verify: true
  - name: local
    registry: localhost:5050/demo/app
    plain-http: true
    insecure: true
    no-harbor: true
    sigstore-root: root.json
    keys: [cosign.pub]
    insecure-ignore-tlog: true
    notation-config: notation
aliases:
  app: open demo/app:v1.0.0
  h: ctx hub
skin:
  value: "#1e1e1e"
  selection: "39"
  title: "#0af"
`

func TestParse(t *testing.T) {
	c, err := Parse([]byte(example), "/home/me/.config/beagle")
	if err != nil {
		t.Fatal(err)
	}
	if c.CurrentContext != "prod" || len(c.Contexts) != 3 || c.Aliases["app"] != "open demo/app:v1.0.0" || c.Skin["value"] != "#1e1e1e" {
		t.Fatalf("%+v", c)
	}
	prod, ok := c.Context("prod")
	if !ok || prod.CertificateOIDCIssuer != "https://token.actions.githubusercontent.com" || !prod.IdentitySet() {
		t.Fatalf("prod %+v", prod)
	}
	home, _ := os.UserHomeDir()
	keys := prod.Policies[0].Keys
	if keys[0] != "/home/me/.config/beagle/keys/library.pub" || keys[1] != filepath.Join(home, "keys/team-a.pub") || keys[2] != "/etc/beagle/b.pub" {
		t.Errorf("policy keys %q", keys)
	}
	local, _ := c.Context("local")
	if !local.PlainHTTP || !local.Insecure || !local.NoHarbor || !local.InsecureIgnoreTlog ||
		local.SigstoreRoot != "/home/me/.config/beagle/root.json" || local.Keys[0] != "/home/me/.config/beagle/cosign.pub" ||
		local.NotationConfig != "/home/me/.config/beagle/notation" {
		t.Errorf("local %+v", local)
	}
	if _, ok := c.Context("nope"); ok {
		t.Error("unknown context found")
	}

	for host, want := range map[string]string{
		"harbor.example.com": "prod", "HARBOR.example.com": "prod", "docker.io": "hub",
		"registry-1.docker.io": "hub", "hub.docker.com": "hub", "localhost:5050": "local", "ghcr.io": "",
	} {
		ctx, ok := c.ForRegistry(host)
		if got := ""; ok {
			got = ctx.Name
			if got != want {
				t.Errorf("ForRegistry(%s) = %s, want %s", host, got, want)
			}
		} else if want != "" {
			t.Errorf("ForRegistry(%s) found nothing", host)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for doc, want := range map[string]string{
		"contexts: [{registry: x}]":                                                                             "context 1 has no name",
		"contexts: [{name: a, registry: x}, {name: a, registry: y}]":                                            `context "a" is defined twice`,
		"contexts: [{name: a}]":                                                                                 `context "a": no registry`,
		"current-context: b\ncontexts: [{name: a, registry: x}]":                                                `current-context "b" is not defined`,
		"contexts: [{name: a, registry: x, plain-http: true, https: true}]":                                     "plain-http and https exclude each other",
		"contexts: [{name: a, registry: x, no-verify: true, keys: [k]}]":                                        "no-verify excludes",
		"contexts: [{name: a, registry: x, no-verify: true, notation-config: n}]":                               "no-verify excludes",
		"contexts: [{name: a, registry: x, no-verify: true, policies: [{repositories: [r], keys: [k]}]}]":       "no-verify excludes",
		"contexts: [{name: a, registry: x, policies: [{keys: [k]}]}]":                                           "policy 1 matches no repositories",
		"contexts: [{name: a, registry: x, policies: [{repositories: [' '], keys: [k]}]}]":                      "empty repository pattern",
		"contexts: [{name: a, registry: x, policies: [{repositories: [r]}]}]":                                   "neither keys nor a certificate identity",
		"contexts: [{name: a, registry: x, policies: [{repositories: [r], certificate-identity-regexp: '('}]}]": "policy 1: error parsing regexp",
		"contexts: [{name: a, registry: x, certificate-oidc-issuer-regexp: '['}]":                               "error parsing regexp",
		"contexts: [{name: a, registry: x, plain_http: true}]":                                                  "field plain_http not found",
		"aliases: {'two words': x}":                                                                             "names are single words",
		"aliases: {a: ' '}":                                                                                     `alias "a" has no command`,
		"skin: {background: '1'}":                                                                               `unknown role "background"`,
		"skin: {value: white}":                                                                                  `"white" is no color`,
		"skin: {value: '256'}":                                                                                  `"256" is no color`,
		"contexts: {name: a}":                                                                                   "cannot unmarshal",
	} {
		if _, err := Parse([]byte(doc), "/"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", doc, err, want)
		}
	}
	if c, err := Parse(nil, "/"); err != nil || len(c.Contexts) != 0 {
		t.Errorf("empty file: %v", err)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if c, err := Load(path, false); err != nil || c.Path != "" {
		t.Fatalf("missing file: %v", err)
	}
	if _, err := Load(path, true); err == nil {
		t.Fatal("a missing file that was asked for")
	}
	if err := os.WriteFile(path, []byte(example), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path, true)
	if err != nil || c.Path != path {
		t.Fatalf("%v %+v", err, c)
	}
	if local, _ := c.Context("local"); local.SigstoreRoot != filepath.Join(dir, "root.json") {
		t.Errorf("relative to the file: %s", local.SigstoreRoot)
	}
	if err := os.WriteFile(path, []byte("contexts: [{name: a}]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, false); err == nil || !strings.HasPrefix(err.Error(), path+": ") {
		t.Errorf("error without the path: %v", err)
	}
}

func TestDefaultPath(t *testing.T) {
	t.Setenv(EnvVar, "/etc/beagle.yaml")
	if p, explicit := DefaultPath(); p != "/etc/beagle.yaml" || !explicit {
		t.Errorf("%s %v", p, explicit)
	}
	t.Setenv(EnvVar, "")
	t.Setenv("XDG_CONFIG_HOME", "/xdg")
	if p, explicit := DefaultPath(); p != "/xdg/beagle/config.yaml" || explicit {
		t.Errorf("%s %v", p, explicit)
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "/home/me")
	if p, _ := DefaultPath(); p != "/home/me/.config/beagle/config.yaml" {
		t.Errorf("%s", p)
	}
	t.Setenv("HOME", "")
	if p, _ := DefaultPath(); p != "" {
		t.Errorf("without a home: %s", p)
	}
}

func TestParseTarget(t *testing.T) {
	for in, want := range map[string][3]string{
		"ghcr.io":                        {"ghcr.io", "", ""},
		"https://ghcr.io/":               {"ghcr.io", "", ""},
		"http://localhost:5050/demo/app": {"localhost:5050", "demo/app", ""},
		"localhost:5050/demo/app:v1":     {"localhost:5050", "demo/app", "v1"},
		"ghcr.io/org/app@sha256:abc":     {"ghcr.io", "org/app", "sha256:abc"},
		"registry:5000/a/b/c":            {"registry:5000", "a/b/c", ""},
	} {
		if h, r, ref := ParseTarget(in); [3]string{h, r, ref} != want {
			t.Errorf("ParseTarget(%s) = %s %s %s", in, h, r, ref)
		}
	}
}

// Docker Hub goes by docker.io under any name, and URLs of its website name
// a repository.
func TestParseTargetDockerHub(t *testing.T) {
	for in, want := range map[string][2]string{
		"index.docker.io/library/nginx:1.27":                                                 {"library/nginx", "1.27"},
		"Registry-1.Docker.io/library/nginx":                                                 {"library/nginx", ""},
		"registry.hub.docker.com/bitnami/redis":                                              {"bitnami/redis", ""},
		"hub.docker.com":                                                                     {"", ""},
		"hub.docker.com/library/nginx@sha256:abc":                                            {"library/nginx", "sha256:abc"},
		"https://hub.docker.com/_/nginx":                                                     {"library/nginx", ""},
		"https://hub.docker.com/_/nginx/tags?name=1.27":                                      {"library/nginx", ""},
		"hub.docker.com/_/nginx:1.27":                                                        {"library/nginx", "1.27"},
		"https://hub.docker.com/r/bitnami/redis/tags":                                        {"bitnami/redis", ""},
		"https://hub.docker.com/r/bitnami/redis#about":                                       {"bitnami/redis", ""},
		"https://hub.docker.com/u/bitnami":                                                   {"", ""},
		"https://hub.docker.com/orgs/bitnami/repositories":                                   {"", ""},
		"https://hub.docker.com/layers/library/nginx/1.27":                                   {"library/nginx", "1.27"},
		"https://hub.docker.com/layers/library/nginx/1.27/images/sha256-abc?context=explore": {"library/nginx", "sha256:abc"},
	} {
		if h, r, ref := ParseTarget(in); h != "docker.io" || [2]string{r, ref} != want {
			t.Errorf("ParseTarget(%s) = %s %s %s", in, h, r, ref)
		}
	}
}

// GitHub package pages name ghcr.io repositories, package lists namespaces.
func TestParseTargetGitHub(t *testing.T) {
	for in, want := range map[string][2]string{
		"https://github.com/orgs/Sigstore/packages/container/package/cosign%2Fcosign":  {"sigstore/cosign/cosign", ""},
		"github.com/users/alice/packages/container/package/app?tag=v1":                 {"alice/app", "v1"},
		"https://github.com/orgs/acme/packages/container/app/123456789?tag=latest":     {"acme/app", "latest"},
		"https://github.com/orgs/acme/packages/container/app/123456789":                {"acme/app", ""},
		"https://github.com/acme/app/pkgs/container/app":                               {"acme/app", ""},
		"https://www.github.com/acme/tools/pkgs/container/tools%2Fcli/versions#top":    {"acme/tools/cli", ""},
		"https://github.com/orgs/Acme/packages":                                        {"acme", ""},
		"https://github.com/orgs/acme/packages?repo_name=app":                          {"acme", ""},
		"https://github.com/alice?tab=packages":                                        {"alice", ""},
		"https://github.com/orgs/acme/packages/container/package/app/versions?filters": {"acme/app", ""},
	} {
		if h, r, ref := ParseTarget(in); h != "ghcr.io" || [2]string{r, ref} != want {
			t.Errorf("ParseTarget(%s) = %s %s %s", in, h, r, ref)
		}
	}
	// Other GitHub pages are no registry.
	for _, in := range []string{"https://github.com/acme/app", "github.com/acme", "github.com/orgs/acme/repositories", "github.com/orgs/acme/packages/container/package/%zz"} {
		if h, _, _ := ParseTarget(in); h != "github.com" {
			t.Errorf("ParseTarget(%s) host %s", in, h)
		}
	}
}

func TestPattern(t *testing.T) {
	for pattern, cases := range map[string]map[string]bool{
		"library/*": {"library/nginx": true, "library/a/b": false, "library": false, "x/library/nginx": false},
		"team-a/**": {"team-a/app": true, "team-a/x/y": true, "team-b/app": false},
		"app?":      {"app1": true, "app": false, "app/": false},
		"a.b/c+d":   {"a.b/c+d": true, "axb/c+d": false},
		"**":        {"anything/at/all": true},
	} {
		re, err := Pattern(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for repo, want := range cases {
			if re.MatchString(repo) != want {
				t.Errorf("%s matches %s: %v", pattern, repo, !want)
			}
		}
	}
}
