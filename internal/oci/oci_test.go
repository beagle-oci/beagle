package oci_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/registry/remote/auth"

	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

func newClient(t *testing.T, r *ocitest.Registry) *oci.Client {
	t.Helper()
	host := r.Start(t)
	c, err := oci.New(host, oci.Options{
		PlainHTTP:  true,
		Credential: func(context.Context, string) (auth.Credential, error) { return auth.EmptyCredential, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestBrowse(t *testing.T) {
	r := ocitest.New()
	f := ocitest.Seed(r)
	c := newClient(t, r)
	ctx := context.Background()

	repos, err := c.Repositories(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(repos, ",") != "demo/app,demo/chart" {
		t.Fatalf("repositories = %v", repos)
	}

	tags, err := c.Tags(ctx, f.Repo)
	if err != nil {
		t.Fatal(err)
	}
	if len(tags) != 3 {
		t.Fatalf("tags = %v", tags)
	}

	desc, err := c.Resolve(ctx, f.Repo, "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if desc.Digest != f.Index.Digest {
		t.Fatalf("resolved %s, want %s", desc.Digest, f.Index.Digest)
	}

	m, err := c.FetchManifest(ctx, f.Repo, desc)
	if err != nil {
		t.Fatal(err)
	}
	if !m.IsIndex() || len(m.Manifests) != 2 {
		t.Fatalf("expected index with 2 manifests, got %+v", m)
	}
	if got := oci.ClassifyManifest(m); got != oci.KindIndex {
		t.Fatalf("index classified as %s", got)
	}

	img, err := c.FetchManifestReference(ctx, f.Repo, f.AMD64.Digest.String())
	if err != nil {
		t.Fatal(err)
	}
	if img.IsIndex() || img.Config == nil || len(img.Layers) != 1 {
		t.Fatalf("unexpected image manifest %+v", img)
	}

	cfg, err := c.FetchBlob(ctx, f.Repo, *img.Config, oci.DefaultMaxBlobSize)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfg), `"amd64"`) {
		t.Fatalf("config = %s", cfg)
	}
	if _, err := c.FetchBlob(ctx, f.Repo, *img.Config, 1); !errors.Is(err, oci.ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}

	chart, err := c.FetchManifestReference(ctx, f.ChartRepo, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	if got := oci.ClassifyManifest(chart); got != oci.KindHelmChart {
		t.Fatalf("chart classified as %s", got)
	}
}

// TestPingWithRepositoryScope plays a registry like cgr.dev: its token
// service refuses anonymous tokens without a repository scope.
func TestPingWithRepositoryScope(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if r.URL.Query().Get("scope") != "repository:chainguard/static:pull" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			fmt.Fprint(w, `{"token":"anonymous"}`)
		case "/v2/":
			if r.Header.Get("Authorization") != "Bearer anonymous" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="test"`, srv.URL))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	c, err := oci.New(strings.TrimPrefix(srv.URL, "http://"), oci.Options{
		PlainHTTP:  true,
		Credential: func(context.Context, string) (auth.Credential, error) { return auth.EmptyCredential, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Ping(ctx, ""); !oci.IsUnauthorized(err) {
		t.Fatalf("ping without a repository: want unauthorized, got %v", err)
	}
	if err := c.Ping(ctx, "chainguard/static"); err != nil {
		t.Fatalf("ping with a repository scope: %v", err)
	}
}

func TestSchema1(t *testing.T) {
	r := ocitest.New()
	ocitest.Seed(r)
	old := r.PushManifest("demo/app", "v0.1.0", oci.MediaTypeDockerSchema1Signed, map[string]any{"schemaVersion": 1, "name": "demo/app", "tag": "v0.1.0"})
	c := newClient(t, r)
	ctx := context.Background()

	var s1 *oci.Schema1Error
	if _, err := c.FetchManifestReference(ctx, "demo/app", "v0.1.0"); !errors.As(err, &s1) || s1.Descriptor.Digest != old.Digest {
		t.Fatalf("fetch: want a schema 1 error for %s, got %v", old.Digest, err)
	}
	if !strings.Contains(s1.Error(), "Docker schema 1") {
		t.Errorf("error text: %s", s1.Error())
	}
	if _, err := c.ResolveTag(ctx, "demo/app", "v0.1.0"); !errors.As(err, &s1) {
		t.Fatalf("resolve: want a schema 1 error, got %v", err)
	}
	// Fetched by descriptor, the registry serves it, but beagle does not read it.
	if _, err := c.FetchManifest(ctx, "demo/app", s1.Descriptor); !errors.As(err, &s1) {
		t.Fatalf("fetch by descriptor: want a schema 1 error, got %v", err)
	}
	// A tag that does not exist stays "not found".
	if _, err := c.FetchManifestReference(ctx, "demo/app", "nope"); err == nil || errors.As(err, &s1) {
		t.Fatalf("missing tag: %v", err)
	}
	if _, err := c.ResolveTag(ctx, "demo/app", "v1.0.0"); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogUnavailable(t *testing.T) {
	r := ocitest.New()
	r.Catalog = false
	ocitest.Seed(r)
	c := newClient(t, r)
	_, err := c.Repositories(context.Background(), 0)
	if !errors.Is(err, oci.ErrCatalogUnavailable) {
		t.Fatalf("expected ErrCatalogUnavailable, got %v", err)
	}

	// How other registries refuse the catalog. (Rate limits and server
	// errors are retried by oras-go and stay errors.)
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v2/_catalog" {
				http.Error(w, `{"errors":[{"code":"UNSUPPORTED"}]}`, status)
			}
		}))
		c, err := oci.New(strings.TrimPrefix(srv.URL, "http://"), oci.Options{
			PlainHTTP:  true,
			Credential: func(context.Context, string) (auth.Credential, error) { return auth.EmptyCredential, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Repositories(context.Background(), 0)
		if !errors.Is(err, oci.ErrCatalogUnavailable) {
			t.Errorf("HTTP %d: expected ErrCatalogUnavailable, got %v", status, err)
		}
		srv.Close()
	}
}

func TestReferrerTree(t *testing.T) {
	for _, tc := range []struct {
		name     string
		api      bool
		status   int
		unlisted bool // cosign tags missing from the tag list
	}{
		{name: "referrers-api", api: true},
		{name: "tag-fallback-404", status: http.StatusNotFound},
		{name: "tag-fallback-405", status: http.StatusMethodNotAllowed},
		{name: "cosign-tags-unlisted", api: true, unlisted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := ocitest.New()
			r.ReferrersAPI = tc.api
			r.ReferrersDisabledStatus = tc.status
			if tc.unlisted {
				r.Unlisted = func(tag string) bool { return strings.HasSuffix(tag, ".sig") }
			}
			f := ocitest.Seed(r)
			c := newClient(t, r)

			tree, err := c.ReferrerTree(context.Background(), f.Repo, f.Index, oci.TreeOptions{})
			if err != nil {
				t.Fatal(err)
			}

			byDigest := map[digest.Digest]*oci.TreeNode{}
			for _, fn := range tree.Flatten() {
				if fn.Node.Err != nil {
					t.Errorf("node %s: %v", fn.Node.Descriptor.Digest, fn.Node.Err)
				}
				byDigest[fn.Node.Descriptor.Digest] = fn.Node
			}

			want := map[digest.Digest]oci.Kind{
				f.Signature.Digest:  oci.KindSignature,
				f.SBOM.Digest:       oci.KindSBOM,
				f.SBOMSig.Digest:    oci.KindSignature,
				f.Provenance.Digest: oci.KindAttestation,
				f.Notation.Digest:   oci.KindSignature,
				f.CosignSig.Digest:  oci.KindSignature,
				f.AMD64.Digest:      oci.KindImage,
				f.ARM64.Digest:      oci.KindImage,
			}
			for d, kind := range want {
				n, ok := byDigest[d]
				if !ok {
					t.Errorf("missing node %s (%s)", d, kind)
					continue
				}
				if n.Kind != kind {
					t.Errorf("node %s: kind %s, want %s", d, n.Kind, kind)
				}
			}

			if n := byDigest[f.CosignSig.Digest]; n != nil && (n.Source != oci.SourceCosignTag || n.Label != f.CosignTag) {
				t.Errorf("cosign tag node = %+v", n)
			}
			if n := byDigest[f.SBOM.Digest]; n != nil && (len(n.Children) != 1 || n.Children[0].Descriptor.Digest != f.SBOMSig.Digest) {
				t.Errorf("SBOM signature not nested under SBOM: %+v", n.Children)
			}
			if n := byDigest[f.AMD64.Digest]; n != nil && (n.Label != "linux/amd64" || len(n.Children) != 1) {
				t.Errorf("amd64 platform node = %+v", n)
			}
			if got, want := tree.Count(), len(want); got != want {
				t.Errorf("tree has %d nodes, want %d", got, want)
			}
		})
	}
}

func TestFlattenPrefixes(t *testing.T) {
	leaf := func() *oci.TreeNode { return &oci.TreeNode{} }
	root := &oci.TreeNode{Children: []*oci.TreeNode{
		{Children: []*oci.TreeNode{leaf(), leaf()}},
		leaf(),
	}}
	var got []string
	for _, n := range root.Flatten() {
		got = append(got, n.Prefix)
	}
	want := []string{"", "├─ ", "│  ├─ ", "│  └─ ", "└─ "}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("prefixes = %q, want %q", got, want)
	}
}

func TestParseSubjectTag(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	tests := []struct {
		tag    string
		ok     bool
		kind   oci.Kind
		scheme string
	}{
		{"sha256-" + hex + ".sig", true, oci.KindSignature, oci.SchemeCosign},
		{"sha256-" + hex + ".att", true, oci.KindAttestation, oci.SchemeCosign},
		{"sha256-" + hex + ".sbom", true, oci.KindSBOM, oci.SchemeCosign},
		{"sha256-" + hex, true, oci.KindReferrersIndex, oci.SchemeReferrersTag},
		{"sha256-" + hex + ".foo", false, 0, ""},
		{"sha256-abc.sig", false, 0, ""},
		{"md5-" + hex + ".sig", false, 0, ""},
		{"v1.0.0", false, 0, ""},
	}
	for _, tt := range tests {
		st, ok := oci.ParseSubjectTag(tt.tag)
		if ok != tt.ok {
			t.Errorf("%s: ok = %v, want %v", tt.tag, ok, tt.ok)
			continue
		}
		if ok && (st.Kind != tt.kind || st.Scheme != tt.scheme || st.Subject.Encoded() != hex) {
			t.Errorf("%s: got %+v", tt.tag, st)
		}
	}
}

func TestClassifyMediaType(t *testing.T) {
	for mt, want := range map[string]oci.Kind{
		ocispec.MediaTypeImageConfig:                                   oci.KindConfig,
		oci.MediaTypeDockerConfig:                                      oci.KindConfig,
		ocispec.MediaTypeEmptyJSON:                                     oci.KindEmpty,
		ocispec.MediaTypeImageLayerGzip:                                oci.KindLayer,
		ocispec.MediaTypeImageLayerZstd:                                oci.KindLayer,
		ocispec.MediaTypeImageLayer:                                    oci.KindLayer,
		"application/vnd.oci.image.layer.nondistributable.v1.tar+gzip": oci.KindLayer,
		"application/vnd.docker.image.rootfs.diff.tar.gzip":            oci.KindLayer,
		"application/vnd.docker.image.rootfs.foreign.diff.tar.gzip":    oci.KindLayer,
		"application/vnd.cncf.helm.config.v1+json":                     oci.KindHelmChart,
		"application/vnd.cncf.helm.chart.content.v1.tar+gzip":          oci.KindHelmChart,
		"application/spdx+json":                                        oci.KindSBOM,
		"application/vnd.dev.sigstore.bundle.v0.3+json":                oci.KindSignature,
		"application/vnd.dev.cosign.simplesigning.v1+json":             oci.KindSignature,
		"application/vnd.unknown.config.v1+json":                       oci.KindUnknown,
		"application/vnd.wasm.content.layer.v1+wasm":                   oci.KindUnknown,
		"": oci.KindUnknown,
	} {
		if got := oci.ClassifyMediaType(mt); got != want {
			t.Errorf("ClassifyMediaType(%q) = %v, want %v", mt, got, want)
		}
	}
	for k, want := range map[oci.Kind]string{oci.KindConfig: "config", oci.KindLayer: "layer", oci.KindEmpty: "empty"} {
		if k.String() != want {
			t.Errorf("Kind(%d).String() = %q, want %q", k, k.String(), want)
		}
	}
}

func TestClassifyDescriptor(t *testing.T) {
	tests := []struct {
		name string
		desc ocispec.Descriptor
		want oci.Kind
	}{
		{"notation", ocispec.Descriptor{ArtifactType: "application/vnd.cncf.notary.signature"}, oci.KindSignature},
		{"cosign bundle signature", ocispec.Descriptor{ArtifactType: "application/vnd.dev.sigstore.bundle.v0.3+json"}, oci.KindSignature},
		{"cosign v3 image signature", ocispec.Descriptor{
			ArtifactType: "application/vnd.dev.sigstore.bundle.v0.3+json",
			Annotations: map[string]string{
				oci.AnnotationSigstoreContent:       "dsse-envelope",
				oci.AnnotationSigstorePredicateType: oci.PredicateCosignSign,
			},
		}, oci.KindSignature},
		{"cosign bundle attestation", ocispec.Descriptor{
			ArtifactType: "application/vnd.dev.sigstore.bundle.v0.3+json",
			Annotations:  map[string]string{oci.AnnotationSigstorePredicateType: "https://slsa.dev/provenance/v1"},
		}, oci.KindAttestation},
		{"spdx", ocispec.Descriptor{ArtifactType: "application/spdx+json"}, oci.KindSBOM},
		{"cyclonedx", ocispec.Descriptor{ArtifactType: "application/vnd.cyclonedx+json"}, oci.KindSBOM},
		{"in-toto", ocispec.Descriptor{ArtifactType: "application/vnd.in-toto+json"}, oci.KindAttestation},
		{"sarif", ocispec.Descriptor{ArtifactType: "application/sarif+json"}, oci.KindVulnReport},
		{"openvex", ocispec.Descriptor{ArtifactType: "application/openvex+json"}, oci.KindVEX},
		{"unknown artifact", ocispec.Descriptor{ArtifactType: "application/x-custom"}, oci.KindArtifact},
		{"index", ocispec.Descriptor{MediaType: ocispec.MediaTypeImageIndex}, oci.KindIndex},
		{"image", ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest}, oci.KindImage},
		{"buildx attestation", ocispec.Descriptor{
			MediaType:   ocispec.MediaTypeImageManifest,
			Annotations: map[string]string{oci.AnnotationDockerReferenceType: "attestation-manifest"},
		}, oci.KindAttestation},
	}
	for _, tt := range tests {
		if got := oci.ClassifyDescriptor(tt.desc); got != tt.want {
			t.Errorf("%s: got %s, want %s", tt.name, got, tt.want)
		}
	}
}

func TestHostHelpers(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost:5000": true, "127.0.0.1:5000": true, "[::1]:5000": true,
		"registry.localhost": true, "ghcr.io": false, "10.0.0.1:5000": false,
	} {
		if got := oci.IsLoopbackHost(host); got != want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}

	hub, err := oci.New("docker.io", oci.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := hub.NormalizeRepository("nginx"); got != "library/nginx" {
		t.Errorf("NormalizeRepository(nginx) = %q", got)
	}
	if got := hub.NormalizeRepository("bitnami/nginx"); got != "bitnami/nginx" {
		t.Errorf("NormalizeRepository(bitnami/nginx) = %q", got)
	}
	// Starting without a repository must not open "library/".
	if got := hub.NormalizeRepository(""); got != "" {
		t.Errorf("NormalizeRepository(\"\") = %q", got)
	}
}

func TestAttachmentsAndCreated(t *testing.T) {
	for _, api := range []bool{true, false} {
		r := ocitest.New()
		r.ReferrersAPI = api
		f := ocitest.Seed(r)
		c := newClient(t, r)
		ctx := context.Background()

		a, err := c.Attachments(ctx, f.Repo, f.Index)
		if err != nil {
			t.Fatal(err)
		}
		// sigstore bundle signature + cosign legacy .sig tag -> "cosign";
		// SBOM and SLSA provenance are attached as well.
		if strings.Join(a.Signatures, ",") != "cosign" || a.Kinds[oci.KindSBOM] != 1 || a.Kinds[oci.KindAttestation] != 1 {
			t.Errorf("index attachments (api=%v) = %+v", api, a)
		}

		amd, err := c.Attachments(ctx, f.Repo, f.AMD64)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(amd.Signatures, ",") != "notation" {
			t.Errorf("amd64 signatures = %v", amd.Signatures)
		}

		arm, err := c.Attachments(ctx, f.Repo, f.ARM64)
		if err != nil {
			t.Fatal(err)
		}
		if arm.Signed() {
			t.Errorf("arm64 should be unsigned: %+v", arm)
		}

		idx, err := c.FetchManifest(ctx, f.Repo, f.Index)
		if err != nil {
			t.Fatal(err)
		}
		created, err := c.Created(ctx, f.Repo, idx)
		if err != nil {
			t.Fatal(err)
		}
		if !created.Equal(ocitest.Created) {
			t.Errorf("created = %v, want %v", created, ocitest.Created)
		}

		chart, err := c.FetchManifestReference(ctx, f.ChartRepo, "0.1.0")
		if err != nil {
			t.Fatal(err)
		}
		if created, _ := c.Created(ctx, f.ChartRepo, chart); !created.IsZero() {
			t.Errorf("chart has no build time, got %v", created)
		}
	}
}

func TestOpenBlob(t *testing.T) {
	r := ocitest.New()
	data := []byte("layer content")
	desc := r.PushBlob("demo/blob", ocispec.MediaTypeImageLayer, data)
	c := newClient(t, r)
	ctx := context.Background()
	read := func(d ocispec.Descriptor) ([]byte, error) {
		rc, err := c.OpenBlob(ctx, "demo/blob", d)
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		var buf strings.Builder
		_, err = io.Copy(&buf, rc)
		return []byte(buf.String()), err
	}
	got, err := read(desc)
	if err != nil || string(got) != string(data) {
		t.Fatalf("read %q, %v", got, err)
	}
	// The reader checks the size and digest of what it read.
	for _, size := range []int64{desc.Size - 1, desc.Size + 1} {
		d := desc
		d.Size = size
		if _, err := read(d); err == nil {
			t.Errorf("size %d: no error", size)
		}
	}
	// Manifests come from the manifests endpoint.
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: desc}
	m.SchemaVersion = 2
	md := r.PushManifest("demo/blob", "v1", ocispec.MediaTypeImageManifest, m)
	if got, err := read(md); err != nil || !strings.Contains(string(got), desc.Digest.String()) {
		t.Errorf("manifest: %s, %v", got, err)
	}
	tampered := r.PushTampered("demo/blob", ocispec.MediaTypeImageLayer, []byte("original data"), []byte("tampered data"))
	if _, err := read(tampered); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Errorf("tampered blob: %v", err)
	}
	other := desc
	other.Digest = digest.FromString("other")
	if _, err := read(other); err == nil {
		t.Error("unknown blob: no error")
	}
}
