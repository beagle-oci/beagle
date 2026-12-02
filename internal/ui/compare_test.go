package ui

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/compare"
	"github.com/beagle-oci/beagle/internal/content"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
	"github.com/beagle-oci/beagle/internal/sigverify"
)

const cmpRepo = "cmp/app"

// pushConfiguredImage pushes an image with a config and history to cmp/app.
func pushConfiguredImage(t *testing.T, r *ocitest.Registry, tag, created string, env []string, layers ...string) ocispec.Descriptor {
	t.Helper()
	cfg := map[string]any{
		"architecture": "amd64", "os": "linux", "created": created,
		"config": map[string]any{"Env": env, "Cmd": []string{"serve"}},
		"rootfs": map[string]any{"type": "layers"},
	}
	var history []map[string]any
	var descs []ocispec.Descriptor
	for _, l := range layers {
		descs = append(descs, r.PushBlob(cmpRepo, ocispec.MediaTypeImageLayerGzip, []byte(l)))
		history = append(history, map[string]any{"created_by": "RUN /bin/sh -c install " + l + " # buildkit"})
	}
	cfg["history"] = history
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: r.PushBlob(cmpRepo, ocispec.MediaTypeImageConfig, data), Layers: descs}
	m.SchemaVersion = 2
	return r.PushManifest(cmpRepo, tag, ocispec.MediaTypeImageManifest, m)
}

func pushIndex(r *ocitest.Registry, tag string, entries map[string]ocispec.Descriptor) {
	idx := ocispec.Index{MediaType: ocispec.MediaTypeImageIndex}
	idx.SchemaVersion = 2
	for _, p := range []string{"amd64", "arm64", "riscv64"} {
		if d, ok := entries[p]; ok {
			d.Platform = &ocispec.Platform{OS: "linux", Architecture: p}
			idx.Manifests = append(idx.Manifests, d)
		}
	}
	r.PushManifest(cmpRepo, tag, ocispec.MediaTypeImageIndex, idx)
}

func compareRegistry(t *testing.T) (*ocitest.Registry, *sigverify.Verifier, digest.Digest) {
	t.Helper()
	r := ocitest.New()
	ocitest.Seed(r)
	s := newSigstore(t)
	v1 := pushConfiguredImage(t, r, "v1", "2026-01-01T00:00:00Z", []string{"FOO=1"}, "base", "deps")
	v2 := pushConfiguredImage(t, r, "v2", "2026-02-01T00:00:00Z", []string{"FOO=2", "BAR=x"}, "base", "deps2", "extra")
	ocitest.PushArtifact(r, cmpRepo, v1, bundleType, bundleAnn, bundleType, string(must(t)(s.SignImage(v1.Digest, alice, issuer))))
	ocitest.PushArtifact(r, cmpRepo, v1, "application/spdx+json", nil, "application/spdx+json", `{"spdxVersion":"SPDX-2.3"}`)
	ocitest.PushArtifact(r, cmpRepo, v2, bundleType, bundleAnn, bundleType, string(must(t)(s.SignImage(v2.Digest, "bob@example.com", issuer))))
	arm := pushConfiguredImage(t, r, "", "2026-01-01T00:00:00Z", nil, "arm")
	pushIndex(r, "idx1", map[string]ocispec.Descriptor{"amd64": v1, "arm64": arm})
	pushIndex(r, "idx2", map[string]ocispec.Descriptor{"amd64": v2, "arm64": arm, "riscv64": v2})
	id, err := sigverify.NewIdentity(alice, "", issuer, "")
	if err != nil {
		t.Fatal(err)
	}
	return r, sigverify.New(s.Material(), sigverify.WithIdentity(id)), v2.Digest
}

func TestCompareTags(t *testing.T) {
	r, verifier, _ := compareRegistry(t)
	h := newHarness(t, r, Options{Repository: cmpRepo})
	h.expect("tags", "tags(cmp/app)", "v1", "v2", "<space>", "mark tag")

	h.key("d")
	h.expect("nothing marked", "Mark a tag with space, then press d on another to compare them")

	// Mark the newer tag; the comparison still runs from old to new.
	selectTag(h, "v2")
	h.key(" ")
	h.expect("marked", "◆ v2", "Marked v2, press d on another tag to compare", "compare with v2")
	h.key("d")
	h.expect("same tag", "Select another tag to compare v2 with")
	selectTag(h, "v1")
	h.key("d")
	h.expect("overview", "overview(cmp/app v1 → v2)", "Type:", "Comparison", "Old:", "v1 (image",
		"Result:", "2 layers added, 1 removed", "DIFF", "FIELD", "V1", "V2", "changed", "Digest",
		"Signatures", "cosign (not verified)", "Attached", "sbom", "<tab>", "layers")

	h.key("tab")
	h.expect("layers", "layers(cmp/app v1 → v2)", "CREATED BY", "RUN install base", "RUN install deps2", "removed", "added")
	h.key("tab")
	h.expect("config", "config(cmp/app v1 → v2)", "SETTING", "env FOO", "env BAR")
	h.key("c")
	if h.copied != "linux/amd64" {
		t.Errorf("copied %q", h.copied)
	}
	h.key("tab")
	h.expect("back to the overview", "overview(cmp/app v1 → v2)")
	h.key("esc")

	// Unmark with space.
	selectTag(h, "v2")
	h.key(" ")
	if screen := h.screen("unmarked"); strings.Contains(screen, "◆") {
		t.Error("still marked")
	}

	// With verification, the signatures are judged.
	h = newHarness(t, r, Options{Repository: cmpRepo, Verifier: verifier})
	h.key(":")
	h.typeText("diff v1 v2")
	h.key("enter")
	h.expect("verified", "✓ cosign, alice@example.com", "! cosign, bob@example.com")
}

// selectTag moves the selection to a tag.
func selectTag(h *harness, tag string) {
	h.t.Helper()
	v := h.app.top().(*tagsView)
	for i, idx := range v.list.visible {
		if v.list.items[idx].name == tag {
			v.list.cursor = i
			return
		}
	}
	h.t.Fatalf("no tag %s", tag)
}

func TestCompareCommand(t *testing.T) {
	r, _, v2 := compareRegistry(t)
	h := newHarness(t, r, Options{})

	h.key(":")
	h.typeText("diff v1")
	h.key("enter")
	h.expect("usage", "usage: :diff <ref> <ref>")
	h.key(":")
	h.typeText("diff v1 v2")
	h.key("enter")
	h.expect("no repository", `"v1" has no tag or digest`)

	h.key(":")
	h.typeText("diff cmp/app:idx1 cmp/app:idx2")
	h.key("enter")
	h.expect("indexes", "overview(cmp/app idx1 → idx2)", "Platforms", "1 platform changed, 1 added")
	h.key("tab")
	h.expect("platforms", "platforms(", "PLATFORM", "linux/amd64", "linux/riscv64", "<enter>", "compare platform")
	h.key("c")
	if h.copied != "linux/amd64" {
		t.Errorf("copied %q", h.copied)
	}
	h.key("enter")
	h.expect("platform comparison", "overview(cmp/app idx1 linux/amd64 → idx2 linux/amd64)", "Platform", "linux/amd64", "layers", "<linux/amd64>")
	h.key("esc")
	h.key("down", "down", "enter")
	h.expect("only one side", "linux/riscv64 is only in one of them")

	// A bare tag refers to the repository on screen.
	h.key(":")
	h.typeText("diff v1 cmp/app@" + v2.String())
	h.key("enter")
	h.expect("digest", "overview(cmp/app v1 → sha256:")

	// Different repositories are named.
	h.key(":")
	h.typeText("diff demo/app:v1.0.0 cmp/app:idx2")
	h.key("enter")
	h.expect("repositories", "overview(demo/app:v1.0.0 → cmp/app:idx2)", "DEMO/APP:V1.0.0")

	h.key(":")
	h.typeText("diff cmp/app:nope cmp/app:v1")
	h.key("enter")
	h.expect("error", "nope")

	// A platform missing on one side.
	v := newCompareView(compareRef{repo: cmpRepo, ref: "idx1", platform: "linux/riscv64"}, compareRef{repo: cmpRepo, ref: "idx2", platform: "linux/riscv64"})
	if v.title() != "compare" || v.crumb() != "linux/riscv64" {
		t.Errorf("before loading: title %q, crumb %q", v.title(), v.crumb())
	}
	h.process(h.app.pushView(v))
	h.expect("missing platform", "idx1 linux/riscv64: no linux/riscv64 manifest")
	if cmd := v.open(compare.Layers, content.Row{}); cmd != nil {
		t.Error("enter outside the platforms table")
	}
}
