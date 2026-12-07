package ui

import (
	"slices"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"

	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
	"github.com/beagle-oci/beagle/internal/sigverify"
)

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"registry.example/team/app@sha256:ab": "registry.example/team/app@sha256:ab",
		"oci://host:5000/charts/web":          "oci://host:5000/charts/web",
		".*":                                  "'.*'",
		"":                                    "''",
		"/keys/my key.pub":                    "'/keys/my key.pub'",
		"it's":                                `'it'\''s'`,
		"^https://github.com/org/.*$":         "'^https://github.com/org/.*$'",
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestCommandLines(t *testing.T) {
	d := digest.FromString("manifest")
	s := digest.FromString("subject")
	alice := sigverify.CosignCheck{Name: "signer alice", Flags: []string{"--certificate-identity", "alice@example.com", "--certificate-oidc-issuer", "https://issuer.example"}}
	anyone := sigverify.CosignCheck{Name: "any signer", Flags: []string{"--certificate-identity-regexp", ".*", "--certificate-oidc-issuer-regexp", ".*"}}
	key := sigverify.CosignCheck{Name: "key cosign.pub", Flags: []string{"--key", "/keys/cosign.pub"}}
	for _, tc := range []struct {
		name   string
		target commandTarget
		want   []string
	}{{
		name:   "image by tag",
		target: commandTarget{host: "registry.example", repo: "team/app", tag: "v1", digest: d, kind: oci.KindImage, checks: []sigverify.CosignCheck{alice}},
		want: []string{
			"docker pull registry.example/team/app:v1",
			"docker pull registry.example/team/app@" + d.String(),
			"cosign verify --certificate-identity alice@example.com --certificate-oidc-issuer https://issuer.example registry.example/team/app@" + d.String(),
			"notation verify registry.example/team/app@" + d.String(),
			"cosign tree registry.example/team/app@" + d.String(),
			"oras discover registry.example/team/app@" + d.String(),
			"crane manifest registry.example/team/app@" + d.String(),
		},
	}, {
		name:   "index by digest",
		target: commandTarget{host: "registry.example", repo: "team/app", digest: d, kind: oci.KindIndex},
		want: []string{
			"docker pull registry.example/team/app@" + d.String(),
			"notation verify registry.example/team/app@" + d.String(),
			"cosign tree registry.example/team/app@" + d.String(),
			"oras discover registry.example/team/app@" + d.String(),
			"crane manifest registry.example/team/app@" + d.String(),
		},
	}, {
		// Docker Hub under its API name, + restored, plain HTTP and
		// insecure TLS spelled per tool.
		name: "chart",
		target: commandTarget{host: "docker.io", repo: "bitnamicharts/redis", tag: "1.2.3_build.4", digest: d, kind: oci.KindHelmChart,
			plainHTTP: true, insecure: true, checks: []sigverify.CosignCheck{anyone}},
		want: []string{
			"helm pull --plain-http --insecure-skip-tls-verify oci://registry-1.docker.io/bitnamicharts/redis --version 1.2.3+build.4",
			"helm show values --plain-http --insecure-skip-tls-verify oci://registry-1.docker.io/bitnamicharts/redis --version 1.2.3+build.4",
			"helm install --plain-http --insecure-skip-tls-verify redis oci://registry-1.docker.io/bitnamicharts/redis --version 1.2.3+build.4",
			"cosign verify --allow-http-registry --allow-insecure-registry --certificate-identity-regexp '.*' --certificate-oidc-issuer-regexp '.*' docker.io/bitnamicharts/redis@" + d.String(),
			"notation verify --insecure-registry docker.io/bitnamicharts/redis@" + d.String(),
			"cosign tree --allow-http-registry --allow-insecure-registry docker.io/bitnamicharts/redis@" + d.String(),
			"oras discover --plain-http --insecure docker.io/bitnamicharts/redis@" + d.String(),
			"crane manifest --insecure docker.io/bitnamicharts/redis@" + d.String(),
		},
	}, {
		// Without a tag helm has no version to ask for.
		name:   "chart by digest",
		target: commandTarget{host: "registry.example", repo: "charts/web", digest: d, kind: oci.KindHelmChart},
		want: []string{
			"notation verify registry.example/charts/web@" + d.String(),
			"cosign tree registry.example/charts/web@" + d.String(),
			"oras discover registry.example/charts/web@" + d.String(),
			"crane manifest registry.example/charts/web@" + d.String(),
		},
	}, {
		name: "attestation",
		target: commandTarget{host: "registry.example", repo: "team/app", digest: d, kind: oci.KindAttestation, subject: s,
			predicates: []string{"https://slsa.dev/provenance/v1"}, checks: []sigverify.CosignCheck{key, anyone}},
		want: []string{
			"oras pull registry.example/team/app@" + d.String(),
			"cosign verify-attestation --type https://slsa.dev/provenance/v1 --key /keys/cosign.pub registry.example/team/app@" + s.String(),
			"cosign verify-attestation --type https://slsa.dev/provenance/v1 --certificate-identity-regexp '.*' --certificate-oidc-issuer-regexp '.*' registry.example/team/app@" + s.String(),
			"crane manifest registry.example/team/app@" + d.String(),
		},
	}, {
		name:   "signature",
		target: commandTarget{host: "localhost:5000", repo: "app", digest: d, kind: oci.KindSignature, subject: s, plainHTTP: true, checks: []sigverify.CosignCheck{alice}},
		want: []string{
			"oras pull --plain-http localhost:5000/app@" + d.String(),
			"cosign verify --allow-http-registry --certificate-identity alice@example.com --certificate-oidc-issuer https://issuer.example localhost:5000/app@" + s.String(),
			"crane manifest --insecure localhost:5000/app@" + d.String(),
		},
	}, {
		name:   "notation signature",
		target: commandTarget{host: "registry.example", repo: "team/app", digest: d, kind: oci.KindSignature, subject: s, notation: true, checks: []sigverify.CosignCheck{alice}},
		want: []string{
			"oras pull registry.example/team/app@" + d.String(),
			"notation verify registry.example/team/app@" + s.String(),
			"crane manifest registry.example/team/app@" + d.String(),
		},
	}, {
		// An SBOM of unknown origin: nothing to verify it against.
		name:   "sbom without subject",
		target: commandTarget{host: "registry.example", repo: "team/app", digest: d, kind: oci.KindSBOM, checks: []sigverify.CosignCheck{anyone}},
		want: []string{
			"oras pull registry.example/team/app@" + d.String(),
			"crane manifest registry.example/team/app@" + d.String(),
		},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, c := range tc.target.commands() {
				if c.purpose == "" || !strings.HasPrefix(c.line, c.tool+" ") {
					t.Errorf("command %+v", c)
				}
				got = append(got, c.line)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("commands:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

func TestCommandsView(t *testing.T) {
	r := ocitest.New()
	f := ocitest.Seed(r)
	h := newHarness(t, r, Options{Repository: f.Repo})
	host := h.app.env.client.Host()
	index := f.Repo + "@" + f.Index.Digest.String()

	// An index by its tag; the test registry speaks plain HTTP.
	h.expect("tags", "tags(demo/app)", "c/C")
	h.filter("v1.0.0")
	h.key("C")
	h.expect("commands", "commands(demo/app:v1.0.0)", "TOOL", "FOR", "COMMAND", "pull the tag",
		"docker pull "+host+"/demo/app:v1.0.0", "copy and go back")
	h.key("c")
	if want := "docker pull " + host + "/demo/app:v1.0.0"; h.copied != want {
		t.Fatalf("copied %q, want %q", h.copied, want)
	}
	h.filter("verify the signatures")
	h.key("enter")
	want := "cosign verify --allow-http-registry --certificate-identity-regexp '.*' --certificate-oidc-issuer-regexp '.*' " + host + "/" + index
	if h.copied != want {
		t.Fatalf("copied %q, want %q", h.copied, want)
	}
	h.expect("back in tags", "Copied cosign verify", "<tags>")

	// An attestation in the referrer tree: verified on its subject.
	h = newHarness(t, r, Options{Repository: f.Repo, Reference: "v1.0.0"})
	host = h.app.env.client.Host()
	h.expect("manifest", "manifest(", "c/C")
	h.key("r")
	h.expect("referrers", "referrers(")
	h.filter("provenance")
	h.key("C")
	h.expect("attestation commands", "oras pull --plain-http "+host+"/"+f.Repo+"@"+f.Provenance.Digest.String())
	h.filter("verify the attestation")
	h.key("enter")
	want = "cosign verify-attestation --allow-http-registry --type https://slsa.dev/provenance/v1 --certificate-identity-regexp '.*' --certificate-oidc-issuer-regexp '.*' " + host + "/" + index
	if h.copied != want {
		t.Fatalf("copied %q, want %q", h.copied, want)
	}

	// A Notation signature on a platform image.
	h = newHarness(t, r, Options{Repository: f.Repo, Reference: "v1.0.0"})
	host = h.app.env.client.Host()
	h.expect("manifest", "manifest(")
	h.key("r")
	h.expect("referrers", "referrers(")
	h.filter("notary")
	h.key("C")
	h.expect("notation commands", "verify the signed manifest")
	h.filter("verify the signed")
	h.key("c")
	if want := "notation verify --insecure-registry " + host + "/" + f.Repo + "@" + f.AMD64.Digest.String(); h.copied != want {
		t.Fatalf("copied %q, want %q", h.copied, want)
	}

	// A Helm chart from the manifest view.
	h = newHarness(t, chartRegistry(t), Options{Repository: chartRepo, Reference: "1.2.3"})
	host = h.app.env.client.Host()
	h.expect("chart", "manifest(")
	h.key("C")
	h.expect("chart commands", "helm pull --plain-http oci://"+host+"/charts/web --version 1.2.3",
		"helm install --plain-http web oci://"+host+"/charts/web --version 1.2.3")
	if s := h.screen("chart commands"); strings.Contains(s, "docker pull") {
		t.Fatalf("docker pull for a chart:\n%s", s)
	}
}
