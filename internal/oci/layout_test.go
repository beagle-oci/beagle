package oci_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	ocilayout "oras.land/oras-go/v2/content/oci"

	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

// layoutRefs reads the names index.json gives manifests, by digest.
func layoutRefs(t *testing.T, dir string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var idx ocispec.Index
	if err := json.Unmarshal(data, &idx); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, m := range idx.Manifests {
		if name := m.Annotations[ocispec.AnnotationRefName]; name != "" || out[m.Digest.String()] == "" {
			out[m.Digest.String()] = name
		}
	}
	return out
}

func TestSaveLayout(t *testing.T) {
	r := ocitest.New()
	f := ocitest.Seed(r)
	c := newClient(t, r)
	ctx := context.Background()

	dir := filepath.Join(t.TempDir(), "app")
	created, err := oci.PrepareLayout(dir)
	if err != nil || !created {
		t.Fatalf("prepare: %v %v", created, err)
	}
	var n atomic.Int64
	res, err := c.SaveLayout(ctx, f.Repo, "v1.0.0", dir, oci.LayoutOptions{Referrers: true, Progress: &n})
	if err != nil {
		t.Fatal(err)
	}
	if res.Root.Digest != f.Index.Digest || res.Referrers != 6 || len(res.Warnings) != 0 || n.Load() == 0 {
		t.Fatalf("result: %+v, %d bytes", res, n.Load())
	}
	refs := layoutRefs(t, dir)
	if refs[f.Index.Digest.String()] != "v1.0.0" || refs[f.CosignSig.Digest.String()] != f.CosignTag {
		t.Errorf("names: %v", refs)
	}
	// Tools that read layouts find everything, attachments included.
	store, err := ocilayout.NewWithContext(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := store.Resolve(ctx, "v1.0.0"); err != nil || d.Digest != f.Index.Digest {
		t.Errorf("resolve: %v %v", d, err)
	}
	for _, d := range []ocispec.Descriptor{f.AMD64, f.ARM64, f.Signature, f.SBOM, f.SBOMSig, f.Provenance, f.Notation, f.CosignSig} {
		if ok, err := store.Exists(ctx, d); !ok || err != nil {
			t.Errorf("%s missing: %v", d.Digest, err)
		}
	}
	pre, err := store.Predecessors(ctx, f.Index)
	if err != nil || len(pre) < 3 {
		t.Errorf("referrers in the layout: %v %v", pre, err)
	}

	// Saving again adds nothing new and keeps the layout.
	if created, err := oci.PrepareLayout(dir); err != nil || created {
		t.Fatalf("prepare existing layout: %v %v", created, err)
	}
	if _, err := c.SaveLayout(ctx, f.Repo, "latest", dir, oci.LayoutOptions{}); err != nil {
		t.Fatal(err)
	}
	if refs := layoutRefs(t, dir); refs[f.Index.Digest.String()] == "" {
		t.Errorf("names after a second save: %v", refs)
	}
}

func TestSaveLayoutPlatform(t *testing.T) {
	r := ocitest.New()
	f := ocitest.Seed(r)
	c := newClient(t, r)
	ctx := context.Background()

	dir := t.TempDir()
	res, err := c.SaveLayout(ctx, f.Repo, "v1.0.0", dir, oci.LayoutOptions{Platform: &ocispec.Platform{OS: "linux", Architecture: "amd64"}, Referrers: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Root.Digest != f.AMD64.Digest || res.Referrers != 1 {
		t.Fatalf("result: %+v", res)
	}
	store, _ := ocilayout.NewWithContext(ctx, dir)
	if d, _ := store.Resolve(ctx, "v1.0.0"); d.Digest != f.AMD64.Digest {
		t.Errorf("v1.0.0 names %s", d.Digest)
	}
	for d, want := range map[*ocispec.Descriptor]bool{&f.Notation: true, &f.ARM64: false, &f.Index: false} {
		if ok, _ := store.Exists(ctx, *d); ok != want {
			t.Errorf("%s in the layout: %v", d.Digest, ok)
		}
	}

	// A digest gets no name; a platform the image lacks is an error.
	dir = t.TempDir()
	if res, err = c.SaveLayout(ctx, f.Repo, f.ARM64.Digest.String(), dir, oci.LayoutOptions{}); err != nil || res.Root.Digest != f.ARM64.Digest {
		t.Fatalf("digest: %+v %v", res, err)
	}
	if refs := layoutRefs(t, dir); refs[f.ARM64.Digest.String()] != "" || len(refs) != 1 {
		t.Errorf("names: %v", refs)
	}
	if _, err := c.SaveLayout(ctx, f.Repo, f.Index.Digest.String(), t.TempDir(), oci.LayoutOptions{Platform: &ocispec.Platform{OS: "windows", Architecture: "amd64"}}); err == nil || !strings.HasPrefix(err.Error(), "platform windows/amd64: ") {
		t.Errorf("missing platform: %v", err)
	}
	if _, err := c.SaveLayout(ctx, f.Repo, "nope", t.TempDir(), oci.LayoutOptions{}); err == nil {
		t.Error("missing tag: no error")
	}
	if _, err := c.SaveLayout(ctx, f.Repo, "sha256:"+strings.Repeat("0", 64), t.TempDir(), oci.LayoutOptions{}); err == nil {
		t.Error("missing digest: no error")
	}
}

func TestSaveLayoutTampered(t *testing.T) {
	r := ocitest.New()
	layer := r.PushTampered("demo/bad", ocispec.MediaTypeImageLayer, []byte("original"), []byte("tampered"))
	cfg := r.PushBlob("demo/bad", ocispec.MediaTypeImageConfig, []byte("{}"))
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{layer}}
	m.SchemaVersion = 2
	r.PushManifest("demo/bad", "v1", ocispec.MediaTypeImageManifest, m)
	dir := t.TempDir()
	if _, err := newClient(t, r).SaveLayout(context.Background(), "demo/bad", "v1", dir, oci.LayoutOptions{}); err == nil {
		t.Fatal("tampered layer saved")
	}
	if _, err := os.Stat(filepath.Join(dir, "blobs", "sha256", layer.Digest.Encoded())); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("tampered blob stored: %v", err)
	}
}

func TestPrepareLayout(t *testing.T) {
	dir := t.TempDir()
	if created, err := oci.PrepareLayout(dir); err != nil || created {
		t.Errorf("empty directory: %v %v", created, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := oci.PrepareLayout(dir); !errors.Is(err, oci.ErrNotLayoutDir) {
		t.Errorf("directory with files: %v", err)
	}
	if _, err := oci.PrepareLayout(filepath.Join(dir, "notes.txt")); err == nil || !strings.Contains(err.Error(), "is no directory") {
		t.Errorf("file: %v", err)
	}
	if _, err := oci.PrepareLayout(filepath.Join(dir, "missing", "app")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing parent: %v", err)
	}
	if oci.IsLayout(dir) {
		t.Error("no layout reported as one")
	}
}
