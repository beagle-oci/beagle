package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/registry/remote/auth"

	"github.com/beagle-oci/beagle/internal/harbor"
	"github.com/beagle-oci/beagle/internal/meta"
	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
	"github.com/beagle-oci/beagle/internal/sigverify"
	"github.com/beagle-oci/beagle/internal/sigverify/sigtest"
)

var ctx = context.Background()

func newClient(t *testing.T, r *ocitest.Registry) *oci.Client {
	t.Helper()
	c, err := oci.New(r.Start(t), oci.Options{
		PlainHTTP:  true,
		Credential: func(context.Context, string) (auth.Credential, error) { return auth.EmptyCredential, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// signedRegistry holds demo/app from ocitest.Seed and signed/app:v1, signed
// by alice, and signed/app:v2, whose signature is for another image.
func signedRegistry(t *testing.T) (*ocitest.Registry, *sigtest.Sigstore, ocitest.Fixture) {
	t.Helper()
	r := ocitest.New()
	f := ocitest.Seed(r)
	s, err := sigtest.New()
	if err != nil {
		t.Fatal(err)
	}
	bundleAnn := map[string]string{oci.AnnotationSigstoreContent: "dsse-envelope", oci.AnnotationSigstorePredicateType: oci.PredicateCosignSign}
	const bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	v1 := ocitest.PushImage(r, "signed/app", "v1", ocitest.Layer(true, ocitest.File{Name: "a", Body: "1"}))
	v2 := ocitest.PushImage(r, "signed/app", "v2", ocitest.Layer(true, ocitest.File{Name: "a", Body: "2"}))
	for _, sig := range []struct {
		subject, signed ocispec.Descriptor
	}{{v1, v1}, {v2, v1}} {
		bundle, err := s.SignImage(sig.signed.Digest, "alice@example.com", "https://issuer.example")
		if err != nil {
			t.Fatal(err)
		}
		ocitest.PushArtifact(r, "signed/app", sig.subject, bundleType, bundleAnn, bundleType, string(bundle))
	}
	r.Tag("signed/app", "gone", digest.Digest("sha256:"+strings.Repeat("0", 64)))
	return r, s, f
}

func names(tags []Tag) string {
	var out []string
	for _, t := range tags {
		out = append(out, t.Name)
	}
	return strings.Join(out, " ")
}

func TestTags(t *testing.T) {
	r, _, _ := signedRegistry(t)
	src := Source{Client: newClient(t, r)}
	tags, err := Tags(ctx, src, "demo/app", TagOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if names(tags) != "latest v1.0.0" {
		t.Fatalf("tags: %s", names(tags))
	}
	v1 := tags[1]
	if v1.Kind != "index" || strings.Join(v1.Platforms, ",") != "linux/amd64,linux/arm64" || !strings.HasPrefix(v1.Digest, "sha256:") ||
		v1.MediaType != ocispec.MediaTypeImageIndex || !v1.Created.Equal(ocitest.Created) {
		t.Errorf("v1.0.0: %+v", v1)
	}
	if strings.Join(v1.Signatures, ",") != "cosign" || strings.Join(v1.Attached, ",") != "sbom,att" || v1.Verification != nil {
		t.Errorf("v1.0.0 attachments: %+v", v1)
	}

	// sha256-* tags only on request; sorting and limits apply before reading.
	tags, err = Tags(ctx, src, "demo/app", TagOptions{All: true, Sort: SortName, Limit: 2})
	if err != nil || names(tags) != "latest sha256-"+strings.TrimPrefix(tags[1].Subject, "sha256:")+".sig" {
		t.Fatalf("all, by name: %s, %v", names(tags), err)
	}
	if tags[1].Scheme == "" || tags[1].Signatures != nil {
		t.Errorf("subject tag: %+v", tags[1])
	}
	tags, _ = Tags(ctx, src, "demo/app", TagOptions{Sort: SortVersion, Limit: 1})
	if names(tags) != "v1.0.0" {
		t.Errorf("highest version: %s", names(tags))
	}
	if _, err := Tags(ctx, src, "no/such", TagOptions{}); err == nil {
		t.Error("missing repository: no error")
	}
}

func TestTagsVerified(t *testing.T) {
	r, s, _ := signedRegistry(t)
	src := Source{Client: newClient(t, r), Verifier: sigverify.New(s.Material())}
	tags, err := Tags(ctx, src, "signed/app", TagOptions{Sort: SortName})
	if err != nil {
		t.Fatal(err)
	}
	if names(tags) != "gone v1 v2" {
		t.Fatalf("tags: %s", names(tags))
	}
	if tags[0].Error == "" || tags[0].Digest != "" {
		t.Errorf("a tag without manifest: %+v", tags[0])
	}
	if v := tags[1].Verification; v == nil || v.Status != "verified" || v.Signer != "alice@example.com" || v.Issuer != "https://issuer.example" {
		t.Errorf("v1: %+v", v)
	}
	if v := tags[2].Verification; v == nil || v.Status != "invalid" || v.Reason == "" {
		t.Errorf("v2: %+v", v)
	}
	if tags[1].Layers != 1 || tags[1].Size == 0 {
		t.Errorf("v1 image: %+v", tags[1])
	}
}

// provider is a meta.Provider like Harbor's.
type provider struct {
	infos map[string]meta.TagInfo
	err   error
}

func (p provider) Name() string                    { return "fake" }
func (p provider) Capabilities() meta.Capabilities { return meta.Capabilities{Pushed: true} }
func (p provider) Tags(context.Context, string) (map[string]meta.TagInfo, error) {
	return p.infos, p.err
}

func TestTagsWithProvider(t *testing.T) {
	r, _, _ := signedRegistry(t)
	pushed := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	src := Source{Client: newClient(t, r), Meta: provider{infos: map[string]meta.TagInfo{
		"v1.0.0": {Pushed: pushed, Signatures: []string{"notation"}, Attached: []string{"sbom", "scan"}, Vulns: &meta.Vulns{Status: "Success", High: 2}},
	}}}
	tags, err := Tags(ctx, src, "demo/app", TagOptions{})
	if err != nil {
		t.Fatal(err)
	}
	v1 := tags[1]
	if !v1.Pushed.Equal(pushed) || strings.Join(v1.Signatures, ",") != "cosign,notation" || strings.Join(v1.Attached, ",") != "sbom,att,scan" ||
		v1.Vulnerabilities == nil || v1.Vulnerabilities.High != 2 {
		t.Errorf("merged: %+v", v1)
	}
	// A failing vendor API leaves the registry's details.
	src.Meta = provider{err: errors.New("API down")}
	tags, err = Tags(ctx, src, "demo/app", TagOptions{})
	if err == nil || !strings.Contains(err.Error(), "fake: API down") || len(tags) != 2 || tags[1].Signatures == nil {
		t.Errorf("failing provider: %v, %+v", err, tags)
	}
}

func TestTagsPullLimited(t *testing.T) {
	r, _, _ := signedRegistry(t)
	tags, err := Tags(ctx, Source{Client: newClient(t, r), PullLimited: true}, "demo/app", TagOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v1 := tags[1]; v1.Digest == "" || v1.Kind != "index" || v1.Platforms != nil || v1.Signatures != nil || !v1.Created.IsZero() {
		t.Errorf("only the digest should be read: %+v", v1)
	}
}

func TestChartTag(t *testing.T) {
	r := ocitest.New()
	cfg := r.PushBlob("charts/web", "application/vnd.cncf.helm.config.v1+json", []byte(`{"name":"web","appVersion":"2.0","description":"A  web\nserver","deprecated":true}`))
	layer := r.PushBlob("charts/web", "application/vnd.cncf.helm.chart.content.v1.tar+gzip", []byte("chart"))
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{layer}}
	m.SchemaVersion = 2
	r.PushManifest("charts/web", "1.2.3", ocispec.MediaTypeImageManifest, m)
	tags, err := Tags(ctx, Source{Client: newClient(t, r)}, "charts/web", TagOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if c := tags[0].Chart; c == nil || c.AppVersion != "2.0" || c.Description != "A web server" || !c.Deprecated || tags[0].Kind != "helm-chart" {
		t.Fatalf("chart: %+v %+v", tags[0], c)
	}
	var buf bytes.Buffer
	if err := WriteTags(&buf, tags); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "deprecated · app 2.0 · A web server") {
		t.Errorf("table:\n%s", buf.String())
	}
}

func TestReadManifest(t *testing.T) {
	r, s, f := signedRegistry(t)
	src := Source{Client: newClient(t, r), Verifier: sigverify.New(s.Material())}
	m, err := ReadManifest(ctx, src, "demo/app", "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != "index" || m.Digest != f.Index.Digest.String() || len(m.Entries) != 2 || m.Entries[0].Name != "linux/amd64" ||
		m.Entries[0].Kind != "image" || strings.Join(m.Attached, ",") != "sbom,att" || !m.Created.Equal(ocitest.Created) {
		t.Errorf("index: %+v", m)
	}
	// The seeded signature is no real bundle.
	if m.Verification == nil || m.Verification.Status == "verified" {
		t.Errorf("verification: %+v", m.Verification)
	}

	m, err = ReadManifest(ctx, src, "demo/app", f.SBOM.Digest.String())
	if err != nil {
		t.Fatal(err)
	}
	if m.Subject != f.Index.Digest.String() || m.ArtifactType != "application/spdx+json" || m.Entries[0].Name != "config" ||
		m.Entries[1].Name != "layer 1" || m.Entries[1].Kind != "sbom" {
		t.Errorf("SBOM: %+v", m)
	}
	var buf bytes.Buffer
	if err := WriteManifest(&buf, m); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Reference:     demo/app@" + f.SBOM.Digest.String(), "Subject:       " + f.Index.Digest.String(), "Signatures:    invalid (cosign): cannot parse bundle", "layer 1  sbom"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("table lacks %q:\n%s", want, buf.String())
		}
	}
	if _, err := ReadManifest(ctx, src, "demo/app", "nope"); err == nil {
		t.Error("missing tag: no error")
	}

	m, _ = ReadManifest(ctx, src, "signed/app", "v1")
	buf.Reset()
	if err := WriteManifest(&buf, m); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Signatures:    verified (cosign), signer alice@example.com, issuer https://issuer.example") {
		t.Errorf("signed manifest:\n%s", buf.String())
	}
}

func TestRepositories(t *testing.T) {
	r, _, _ := signedRegistry(t)
	src := Source{Client: newClient(t, r)}
	repos, err := Repositories(ctx, src, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range repos {
		got = append(got, r.Name)
	}
	if strings.Join(got, " ") != "demo/app demo/chart signed/app" {
		t.Errorf("catalog: %v", got)
	}
	if repos, _ := Repositories(ctx, src, "", 1); len(repos) != 1 {
		t.Errorf("limit: %v", repos)
	}
	r.Catalog = false
	if _, err := Repositories(ctx, src, "", 0); !errors.Is(err, oci.ErrCatalogUnavailable) {
		t.Errorf("no catalog: %v", err)
	}
}

func TestHarborRepositories(t *testing.T) {
	r := ocitest.New()
	r.Harbor = &ocitest.HarborAPI{Version: "v2.12.2", Private: map[string]bool{"team": true}}
	ocitest.Seed(r)
	ocitest.PushImage(r, "team/tool", "v1")
	client := newClient(t, r)
	hc, err := harbor.Detect(ctx, client.BaseURL(), client.HTTPClient(), func(context.Context) (string, string, error) { return "", "", nil })
	if err != nil {
		t.Fatal(err)
	}
	src := Source{Client: client, Harbor: hc}
	repos, err := Repositories(ctx, src, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(repos) != 2 || repos[0].Name != "demo/app" || repos[0].Visibility != "public" || repos[0].Artifacts == 0 {
		t.Errorf("all projects: %+v", repos)
	}
	repos, err = Repositories(ctx, src, "demo", 0)
	if err != nil || len(repos) != 2 {
		t.Errorf("project demo: %+v, %v", repos, err)
	}
	if _, err := Repositories(ctx, src, "nope", 0); err == nil || !strings.Contains(err.Error(), `no Harbor project "nope"`) {
		t.Errorf("unknown project: %v", err)
	}
}

// lister is a meta.Lister like Docker Hub's.
type lister struct{ incomplete bool }

func (lister) About() (string, string) { return "fake", "" }
func (lister) DefaultNamespace(context.Context) (string, error) {
	return "library", nil
}
func (l lister) Repositories(_ context.Context, ns string) ([]meta.Repository, error) {
	repos := []meta.Repository{{Name: ns + "/nginx", Pulls: 1000, Stars: 5, Description: "web\x1b[31m server", Updated: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}}
	if l.incomplete {
		return repos, meta.ErrIncomplete
	}
	return repos, nil
}

func TestListerRepositories(t *testing.T) {
	r := ocitest.New()
	src := Source{Client: newClient(t, r), Lister: lister{}}
	repos, err := Repositories(ctx, src, "", 0)
	if err != nil || len(repos) != 1 || repos[0].Name != "library/nginx" || repos[0].Pulls != 1000 {
		t.Fatalf("default namespace: %+v, %v", repos, err)
	}
	src.Lister = lister{incomplete: true}
	repos, err = Repositories(ctx, src, "bitnami", 0)
	if !errors.Is(err, meta.ErrIncomplete) || len(repos) != 1 || repos[0].Name != "bitnami/nginx" {
		t.Fatalf("incomplete: %+v, %v", repos, err)
	}
	var buf bytes.Buffer
	if err := WriteRepositories(&buf, repos); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"REPOSITORY     PULLS  STARS  UPDATED", "bitnami/nginx  1000   5", "web␛[31m server"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "VISIBILITY") || strings.Contains(out, "\x1b") {
		t.Errorf("table:\n%q", out)
	}
	buf.Reset()
	if err := WriteJSON(&buf, repos); err != nil {
		t.Fatal(err)
	}
	var back []map[string]any
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil || back[0]["updated"] != "2026-01-02T03:04:05Z" || back[0]["visibility"] != nil {
		t.Errorf("json: %s", buf.String())
	}
}

func TestWriteTags(t *testing.T) {
	created := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	tags := []Tag{
		{Name: "v1", Digest: "sha256:" + strings.Repeat("a", 64), Kind: "index", Platforms: []string{"linux/amd64"}, Created: created,
			Signatures: []string{"cosign"}, Verification: &Verification{Status: "verified", Format: "cosign"}, Attached: []string{"sbom"},
			Vulnerabilities: &Vulnerabilities{Status: "Success", Critical: 1, High: 2}},
		{Name: "v2", Digest: "sha256:" + strings.Repeat("b", 64), Kind: "image", Layers: 1, Size: 2048, Vulnerabilities: &Vulnerabilities{Status: "Success"}},
		{Name: "v3", Kind: "artifact", ArtifactType: "application/x", Vulnerabilities: &Vulnerabilities{Status: "Running"}},
		{Name: "sha256-x.sig", Subject: "sha256:" + strings.Repeat("c", 64), Scheme: "cosign"},
		{Name: "gone", Error: "not\tfound"},
		{Name: "old", Warning: "Docker schema 1 manifest, not read"},
	}
	var buf bytes.Buffer
	if err := WriteTags(&buf, tags); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"TAG           DIGEST               KIND      SIGNED             ATTACHED  CREATED              VULNS    INFO",
		"sha256:aaaaaaaaaaaa  index     verified (cosign)  sbom      " + created.Local().Format("2006-01-02 15:04:05") + "  C1 H2    linux/amd64",
		"1 layer, 2.0 KiB", "clean", "running", "application/x", "→ sha256:cccccccccccc (cosign)", "error: not␉found", "Docker schema 1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "PUSHED") {
		t.Errorf("empty optional column shown:\n%s", out)
	}
}

func TestDescribeSignatures(t *testing.T) {
	for _, c := range []struct {
		formats []string
		v       *Verification
		want    string
	}{
		{nil, nil, "none"},
		{[]string{"cosign", "notation"}, nil, "cosign, notation (not verified)"},
		{[]string{"cosign"}, &Verification{Status: "untrusted", Format: "cosign", Signer: "bob", Expected: "alice"}, "untrusted (cosign), signer bob, expected alice"},
		{[]string{"cosign"}, &Verification{Status: "verified", Format: "cosign", Key: "cosign.pub"}, "verified (cosign), key cosign.pub"},
		{[]string{"notation"}, &Verification{Status: "unverified", Format: "notation", Reason: "no trust policy"}, "unverified (notation): no trust policy"},
	} {
		if got := describeSignatures(c.formats, c.v); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
	if got := humanSize(3 << 30); got != "3.0 GiB" {
		t.Errorf("humanSize: %s", got)
	}
}
