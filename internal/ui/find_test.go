package ui

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/find"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

// pushSBOM pushes an image with an SPDX SBOM listing one package.
func pushSBOM(r *ocitest.Registry, repo, tag, name, version string) ocispec.Descriptor {
	img := ocitest.PushImage(r, repo, tag, ocitest.Layer(true, ocitest.File{Name: "f", Body: repo + tag}))
	sbom := fmt.Sprintf(`{"spdxVersion":"SPDX-2.3","name":"x","packages":[{"name":%q,"versionInfo":%q,"licenseConcluded":"MIT",`+
		`"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/%s@%s"}]},{"name":"zlib","versionInfo":"1.3"}]}`, name, version, name, version)
	ocitest.PushArtifact(r, repo, img, "application/spdx+json", nil, "application/spdx+json", sbom)
	return img
}

// fastFindTicks lets the harness, which waits 150ms for a command, see
// every tick of a search.
func fastFindTicks(t *testing.T) {
	orig := findTick
	findTick = 5 * time.Millisecond
	t.Cleanup(func() { findTick = orig })
}

func findRegistry() *ocitest.Registry {
	r := ocitest.New()
	pushSBOM(r, "team-a/api", "v1.0.0", "xz-utils", "5.4.1")
	v2 := pushSBOM(r, "team-a/api", "v2.0.0", "xz-utils", "5.6.0")
	r.Tag("team-a/api", "latest", v2.Digest)
	pushSBOM(r, "team-a/api", "v0.9.0", "xz-utils", "5.2.5")
	pushSBOM(r, "team-a/api", "v0.8.0", "xz-utils", "5.2.4")
	pushSBOM(r, "team-b/web", "1.0", "openssl", "3.3.1")
	return r
}

func TestFind(t *testing.T) {
	fastFindTicks(t)
	h := newHarness(t, findRegistry(), Options{})
	h.expect("repos", "team-a/api", "team-b/web")

	h.command("find xz-utils")
	s := h.expect("results", "find(xz-utils in 2 repositories)[3]",
		"Searched the 3 highest tags: 2/2 repositories, 4 tags, 4 SBOMs",
		"REPOSITORY", "PLATFORM", "team-a/api", "v2.0.0", "5.6.0", "v1.0.0", "5.4.1", "v0.9.0", "5.2.5", "MIT")
	if strings.Contains(s, "5.2.4") || strings.Contains(s, "latest") || strings.Contains(s, "openssl") {
		t.Fatalf("searched more than the 3 highest tags or other packages:\n%s", s)
	}

	// enter opens the SBOM, filtered to the package.
	h.key("G")
	h.key("enter")
	s = h.expect("sbom", "SBOM (SPDX 2.3)", "xz-utils")
	if strings.Contains(s, "zlib") {
		t.Fatalf("SBOM not filtered:\n%s", s)
	}
	h.key("esc")
	h.expect("sbom-unfiltered", "zlib")
	h.key("esc")
	h.expect("back", "find(xz-utils in 2 repositories)")

	h.key("c")
	if !strings.Contains(h.copied, "/team-a/api@sha256:") {
		t.Errorf("copied %q", h.copied)
	}
	h.key("s")
	h.expect("subject", "manifest", "team-a/api")
	h.key("esc")

	// a searches every tag; latest is v2.0.0.
	h.key("a")
	h.expect("all-tags", "find(xz-utils in 2 repositories)[5]", "Searched all tags", "latest", "5.2.4")
	h.key("a")
	h.expect("three-tags", "[3]")

	// A filtered list narrows the scope.
	h.key("esc")
	h.filter("team-b")
	h.command("find openssl@3")
	h.expect("filtered", "find(openssl@3 in 1 repository)[1]", "team-b/web", "3.3.1")
	h.command("find xz-utils")
	h.expect("none", "find(xz-utils in 1 repository)[0]", "No SBOM lists xz-utils.", "to search all tags.")
}

func TestFindInRepository(t *testing.T) {
	fastFindTicks(t)
	h := newHarness(t, findRegistry(), Options{Repository: "team-a/api"})
	h.command("find pkg:deb/debian/xz-utils@5.6")
	h.expect("repo", "find(pkg:deb/debian/xz-utils@5.6 in team-a/api)[1]", "v2.0.0")
	h.command("find")
	h.expect("no-query", "name a package")
}

func TestFindHarborProjects(t *testing.T) {
	fastFindTicks(t)
	r := findRegistry()
	r.Harbor = &ocitest.HarborAPI{Version: "v2.12.2", ProxyCache: map[string]bool{"cache": true}}
	pushSBOM(r, "cache/mirror", "1", "openssl", "1.1.1")
	h := newHarness(t, r, Options{})
	h.expect("projects", "team-a", "team-b", "cache")
	h.command("find openssl")
	s := h.expect("results", "find(openssl in all projects)[1]", "team-b/web", "2/2 repositories")
	if strings.Contains(s, "cache/mirror") {
		t.Fatalf("searched a proxy cache:\n%s", s)
	}
	h.key("esc")
	h.filter("team-a")
	h.command("find xz-utils")
	h.expect("one-project", "find(xz-utils in project team-a)[3]")
}

func TestFindStops(t *testing.T) {
	r := findRegistry()
	h := newHarness(t, r, Options{})
	q, _ := find.ParseQuery("xz")
	v := newFindView(q, findScope{label: "x", repos: func(ctx context.Context, _ *env) ([]string, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	e := h.app.env
	v.init(e)
	if !v.loading() || !v.back() {
		t.Fatal("a running search does not stop")
	}
	deadline := time.Now().Add(5 * time.Second)
	for v.loading() && time.Now().Before(deadline) {
		v.update(e, findTickMsg{viewID: v.id(), search: v.search})
		time.Sleep(time.Millisecond)
	}
	v.setSize(120, 20)
	if v.loading() || v.back() || !strings.Contains(v.render(), "(stopped)") {
		t.Fatalf("stopped search:\n%s", v.render())
	}
}
