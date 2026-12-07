package ui

import (
	"net/http"
	"strings"
	"testing"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/ghcr"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

// ghcrRegistry stands in for ghcr.io: the organization acme with a public,
// a nested and a private package, and the user alice the token belongs to.
func ghcrRegistry(t *testing.T) (*ocitest.Registry, *ghcr.Client) {
	t.Helper()
	r := ocitest.New()
	push := func(repo, tag string) {
		cfg := r.PushBlob(repo, ocispec.MediaTypeImageConfig, []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers"}}`))
		layer := r.PushBlob(repo, ocispec.MediaTypeImageLayerGzip, []byte(repo+":"+tag))
		m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{layer}}
		m.SchemaVersion = 2
		r.PushManifest(repo, tag, ocispec.MediaTypeImageManifest, m)
	}
	push("acme/app", "v1")
	push("acme/app", "v2")
	push("acme/tools/cli", "1.0.0")
	push("acme/internal", "dev")
	push("alice/notes", "v1")
	g := &ocitest.GitHub{
		Registry: r, Token: "ghp_test", Login: "alice", Orgs: []string{"acme"},
		Private:   []string{"acme/internal"},
		Sources:   map[string]string{"acme/app": "acme/app-src"},
		PushTimes: map[string]time.Time{"acme/tools/cli:1.0.0": time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)},
	}
	gh := ghcr.New(http.DefaultClient, "ghp_test", "docker login")
	gh.BaseURL = g.Start(t)
	return r, gh
}

func TestGHCRNamespace(t *testing.T) {
	r, gh := ghcrRegistry(t)
	h := newHarness(t, r, Options{Lister: gh, Metadata: gh, Namespace: "Acme"})
	old := relativeTimes
	relativeTimes = false
	t.Cleanup(func() { relativeTimes = old })

	screen := h.expect("packages", "repositories(acme)[3]", "NAME", "VISIBILITY", "VERSIONS", "UPDATED", "SOURCE",
		"acme/app", "acme/tools/cli", "acme/internal", "private", "acme/app-src",
		"GitHub:", "packages API (token from docker login)")
	if r := row(t, screen, "│ acme/app "); !strings.Contains(r, "public") || !strings.Contains(r, " 2 ") {
		t.Errorf("acme/app row %q", r)
	}

	// A nested package, with its push time from the API.
	h.filter("tools")
	h.key("enter")
	h.expect("tags", "tags(acme/tools/cli · GitHub)[1]", "PUSHED", "2026-11-03")
	h.key("esc", "esc")
	h.expect("back", "repositories(acme)[3]")

	// Another owner.
	h.key(":")
	h.typeText("repos alice")
	h.key("enter")
	h.expect("alice", "repositories(alice)[1]", "alice/notes", "<repositories>   <repositories>")
	h.key(":")
	h.typeText("repos")
	h.key("enter")
	h.expect("start view", "repositories(acme)[3]")

	// Without a namespace: the user of the token.
	h = newHarness(t, r, Options{Lister: gh, Metadata: gh})
	h.expect("own", "repositories(alice)[1]", "alice/notes")

	// A repository opens below its owner's packages.
	h = newHarness(t, r, Options{Lister: gh, Metadata: gh, Repository: "acme/app"})
	h.expect("repository", "tags(acme/app · GitHub)[2]", "<repositories>   <tags>")
	h.key("esc")
	h.expect("its owner", "repositories(acme)[3]")
}

func TestGHCRWithoutToken(t *testing.T) {
	r, _ := ghcrRegistry(t)
	h := newHarness(t, r, Options{Lister: ghcr.New(nil, "", ""), Namespace: "acme"})
	h.expect("no token", "repositories(acme)", "GitHub lists packages only with a token.",
		"Run docker login ghcr.io with a personal access token (classic)", "that has the read:packages scope, or set GITHUB_TOKEN.",
		":repo <owner>/<name>", "no token, packages not listed")
	if strings.Contains(h.screen("no token"), "Error") {
		t.Fatal("no flash for a missing token")
	}

	// The registry still works.
	h.key(":")
	h.typeText("repo acme/app")
	h.key("enter")
	h.expect("tags", "tags(acme/app)[2]", "v1", "v2")
}

func TestReposNamespaceElsewhere(t *testing.T) {
	r := ocitest.New()
	ocitest.Seed(r)
	h := newHarness(t, r, Options{})
	h.key(":")
	h.typeText("repos demo")
	h.key("enter")
	h.expect("no lister", "this registry lists no namespaces", "repositories[2]")
}
