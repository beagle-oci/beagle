package ui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/content"
	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

const contentRepo = "content/app"

func testdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "content", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// contentRegistry adds content/app:v1, an image with an SPDX SBOM, a
// CycloneDX SBOM with vulnerabilities, a SARIF report, OpenVEX and CSAF VEX
// documents, and a signed SLSA provenance and CycloneDX VEX attached, and
// content/app:buildx, a BuildKit-style attestation manifest with an SBOM and
// a provenance statement as two layers.
func contentRegistry(t *testing.T) *ocitest.Registry {
	t.Helper()
	r := ocitest.New()
	s := newSigstore(t)
	cfg := r.PushBlob(contentRepo, ocispec.MediaTypeImageConfig, []byte(`{"architecture":"amd64","os":"linux"}`))
	layer := r.PushBlob(contentRepo, ocispec.MediaTypeImageLayerGzip, []byte("app"))
	img := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{layer}}
	img.SchemaVersion = 2
	app := r.PushManifest(contentRepo, "v1", ocispec.MediaTypeImageManifest, img)

	ocitest.PushArtifact(r, contentRepo, app, "application/spdx+json", nil, "application/spdx+json", testdata(t, "spdx.json"))
	ocitest.PushArtifact(r, contentRepo, app, "application/sarif+json", nil, "application/sarif+json", testdata(t, "sarif-trivy.json"))
	ocitest.PushArtifact(r, contentRepo, app, "application/vnd.openvex+json", nil, "application/vnd.openvex+json", testdata(t, "openvex.json"))
	ocitest.PushArtifact(r, contentRepo, app, "application/csaf+json", nil, "application/json", testdata(t, "csaf-vex.json"))
	ocitest.PushArtifact(r, contentRepo, app, "application/vnd.cyclonedx+json", nil, "application/vnd.cyclonedx+json", testdata(t, "cyclonedx-trivy.json"))
	vex := must(t)(s.AttestPredicate(app.Digest, "https://cyclonedx.org/bom", json.RawMessage(testdata(t, "cyclonedx-vex.json")), alice, issuer))
	ocitest.PushArtifact(r, contentRepo, app, bundleType, map[string]string{
		oci.AnnotationSigstoreContent:       "dsse-envelope",
		oci.AnnotationSigstorePredicateType: "https://cyclonedx.org/bom",
	}, bundleType, string(vex))
	var prov struct {
		Predicate json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal([]byte(testdata(t, "slsa-v1-github.json")), &prov); err != nil {
		t.Fatal(err)
	}
	bundle := must(t)(s.AttestPredicate(app.Digest, "https://slsa.dev/provenance/v1", prov.Predicate, alice, issuer))
	ocitest.PushArtifact(r, contentRepo, app, bundleType, map[string]string{
		oci.AnnotationSigstoreContent:       "dsse-envelope",
		oci.AnnotationSigstorePredicateType: "https://slsa.dev/provenance/v1",
	}, bundleType, string(bundle))

	// BuildKit attestation manifest: statements as plain in-toto layers.
	sbom := r.PushBlob(contentRepo, "application/vnd.in-toto+json",
		[]byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document","subject":[],"predicate":`+testdata(t, "spdx.json")+`}`))
	provenance := r.PushBlob(contentRepo, "application/vnd.in-toto+json", []byte(testdata(t, "slsa-v02-buildkit.json")))
	// BuildKit and cosign note the predicate type on the layer.
	sbom.Annotations = map[string]string{oci.AnnotationInTotoPredicateType: "https://spdx.dev/Document"}
	provenance.Annotations = map[string]string{oci.AnnotationPredicateType: "https://slsa.dev/provenance/v0.2"}
	att := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{sbom, provenance}}
	att.SchemaVersion = 2
	r.PushManifest(contentRepo, "buildx", ocispec.MediaTypeImageManifest, att)
	return r
}

// openReferrer opens the referrer tree of v1 and selects the row matching
// filter.
func openReferrer(h *harness, filter string) {
	h.key("r")
	h.expect("referrers", "referrers("+contentRepo+":v1)")
	h.key("/")
	h.typeText(filter)
	h.key("enter")
}

func TestDocumentViewSBOM(t *testing.T) {
	r := contentRegistry(t)
	h := newHarness(t, r, Options{Repository: contentRepo, Reference: "v1"})
	h.expect("manifest", "manifest(")
	openReferrer(h, "spdx")
	h.key("v")
	screen := h.expect("sbom", "packages(content/app@", "Type:", "SBOM (SPDX 2.3)", "Licenses:", "GPL-2.0-only 1")
	for _, want := range []string{"NAME", "VERSION", "LICENSE", "busybox", "1.36.1-r29", "pkg:apk/alpine/musl@1.2.5-r0"} {
		if !strings.Contains(screen, want) {
			t.Errorf("SBOM view lacks %q", want)
		}
	}

	h.key("/")
	h.typeText("musl")
	h.key("enter")
	screen = h.expect("filtered", "packages(content/app@")
	if strings.Contains(screen, "busybox") || !strings.Contains(screen, "musl") {
		t.Fatalf("filter musl:\n%s", screen)
	}
	h.key("c")
	if h.copied != "pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64" {
		t.Fatalf("copied %q", h.copied)
	}
	h.expect("copied", "Copied pkg:apk/alpine/musl")

	h.key("y")
	h.expect("raw", "spdxVersion", "SPDX-2.3")
}

// TestHarborSBOM opens an SBOM the way Harbor's scanner attaches it: the
// config and the layer both of type application/vnd.goharbor.harbor.sbom.v1,
// no artifactType, the SPDX document as the uncompressed layer.
func TestHarborSBOM(t *testing.T) {
	const harborSBOM = "application/vnd.goharbor.harbor.sbom.v1"
	r := ocitest.New()
	cfg := r.PushBlob(contentRepo, ocispec.MediaTypeImageConfig, []byte(`{"architecture":"amd64","os":"linux"}`))
	layer := r.PushBlob(contentRepo, ocispec.MediaTypeImageLayerGzip, []byte("app"))
	img := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{layer}}
	img.SchemaVersion = 2
	app := r.PushManifest(contentRepo, "v1", ocispec.MediaTypeImageManifest, img)
	sbomCfg := r.PushBlob(contentRepo, harborSBOM, []byte(`{"architecture":"","created":"0001-01-01T00:00:00Z","history":[{"created":"0001-01-01T00:00:00Z","author":"harbor","created_by":"harbor"}],"os":"","rootfs":{"type":"layers","diff_ids":[]},"config":{}}`))
	sbomLayer := r.PushBlob(contentRepo, harborSBOM, []byte(testdata(t, "spdx.json")))
	sbom := ocispec.Manifest{
		MediaType: ocispec.MediaTypeImageManifest, Config: sbomCfg, Layers: []ocispec.Descriptor{sbomLayer},
		Subject:     &ocispec.Descriptor{MediaType: app.MediaType, Digest: app.Digest, Size: app.Size},
		Annotations: map[string]string{"created-by": "Harbor", "org.opencontainers.artifact.description": "SPDX JSON SBOM"},
	}
	sbom.SchemaVersion = 2
	r.PushManifest(contentRepo, "", ocispec.MediaTypeImageManifest, sbom)

	h := newHarness(t, r, Options{Repository: contentRepo, Reference: "v1"})
	h.expect("manifest", "manifest(")
	openReferrer(h, "goharbor")
	h.key("v")
	h.expect("sbom", "packages(content/app@", "SBOM (SPDX 2.3)", "busybox", "1.36.1-r29")
	h.key("y")
	h.expect("raw", "spdxVersion", "SPDX-2.3")

	// The layer opens as text from the manifest too.
	h.key("esc", "esc", "enter")
	h.expect("sbom manifest", "manifest(", harborSBOM)
	h.filter("layer")
	h.key("enter")
	h.expect("layer", "spdxVersion")
}

func TestDocumentViewReportsAndProvenance(t *testing.T) {
	r := contentRegistry(t)
	for _, c := range []struct {
		filter string
		want   []string
	}{
		// The CycloneDX VEX attestation says libssl3 is not affected.
		{"sarif", []string{"findings(", "Vulnerability report (SARIF 2.1.0)", "1 critical, 1 low open, 1 resolved by VEX", "CVE-2026-0001", "libcrypto3", "3.3.2-r1"}},
		{"openvex", []string{"statements(", "VEX (OpenVEX v0.2.0)", "not_affected", "under_investigation"}},
		{"cyclonedx.org/bom", []string{"statements(", "VEX (CycloneDX 1.6)", "Predicate:", "code_not_reachable", "update: Rebuild on musl"}},
		{"csaf", []string{"statements(", "VEX (CSAF 2.0)", "ACME PSIRT", "ACME-VEX-2026-0042 version 3", "JUSTIFICATION / ACTION", "vulnerable_code_not_in_execute_path"}},
		{"slsa.dev/provenance/v1", []string{"materials(", "Provenance (SLSA v1)", "Builder:", "Commit:", "7ab9421f0e1d2c3b4a5968778695a4b3c2d1e0f9", "git+https://github.com/beagle-oci/beagle"}},
	} {
		t.Run(c.filter, func(t *testing.T) {
			h := newHarness(t, r, Options{Repository: contentRepo, Reference: "v1"})
			h.expect("manifest", "manifest(")
			openReferrer(h, c.filter)
			h.key("v")
			h.expect(c.filter, c.want...)
		})
	}
}

func TestDocumentViewTables(t *testing.T) {
	r := contentRegistry(t)
	h := newHarness(t, r, Options{Repository: contentRepo, Reference: "v1"})
	h.expect("manifest", "manifest(")
	openReferrer(h, "cyclonedx+json")
	h.key("v")
	h.expect("packages", "packages(content/app@", " packages │ findings ", "SBOM (CycloneDX 1.6)", "Findings:", "1 critical, 2 high, 1 low, 1 unknown open, 1 resolved by VEX", "<tab>", "jackson-databind")

	h.key("tab")
	h.expect("findings", "findings(content/app@", "SEVERITY", "FIXED", "CVE-2020-9548", "2.9.10.4", "6.0.3.1, 5.2.4.3")
	h.key("c")
	if h.copied != "CVE-2020-9548" {
		t.Fatalf("copied %q", h.copied)
	}
	h.key("tab")
	h.expect("back to packages", "packages(content/app@", "PURL")
}

func TestDocumentViewLayers(t *testing.T) {
	r := contentRegistry(t)

	// The layers are labeled with their predicate types. v on the manifest
	// shows the first document, tab goes on to the next; v on a layer row
	// starts with that layer.
	h := newHarness(t, r, Options{Repository: contentRepo, Reference: "buildx"})
	h.expect("manifest", "layer 2", "https://spdx.dev/Document", "https://slsa.dev/provenance/v0.2")
	h.key("v")
	// The tabs name the documents.
	h.expect("first layer", " SBOM (SPDX 2.3) │ Provenance (SLSA v0.2) ", "Predicate:", "https://spdx.dev/Document",
		"Document:", "1 of 2 in this manifest", "<tab>", "Provenance (SLSA v0.2)")
	h.key("tab")
	h.expect("second document", "Provenance (SLSA v0.2)", "2 of 2", "Entry point:")
	h.key("tab")
	h.expect("back to the first", "SBOM (SPDX 2.3)", "1 of 2")
	h.key("esc")
	h.key("down", "down", "v")
	h.expect("second layer", "Provenance (SLSA v0.2)", "2 of 2", "Entry point:", "Dockerfile", "pkg:docker/golang@1.27-alpine")

	// An image has nothing to view.
	h = newHarness(t, r, Options{Repository: contentRepo, Reference: "v1"})
	h.expect("image", "manifest(")
	if strings.Contains(h.screen("hints"), "view SBOM") {
		t.Error("images should not advertise v")
	}
	h.key("v")
	h.expect("nothing", "no SBOM, provenance, vulnerability report, VEX or Helm chart in this manifest")
	h.key("y")
	if screen := h.expect("no raw content", "no SBOM"); strings.Contains(screen, "<blob>") {
		t.Fatal("y without a document should stay put")
	}
}

func TestDocumentHelpers(t *testing.T) {
	for item, want := range map[string]string{"packages": "purl", "findings": "ID", "materials": "URI", "statements": "vulnerability", "values": "key",
		"dependencies": "repository", "files": "path", "README": "line", "other": "value"} {
		if got := copyWhat(item); got != want {
			t.Errorf("copyWhat(%s) = %q", item, got)
		}
	}
	if severityStyle("low") != nil || severityStyle("critical") == nil {
		t.Error("severity styles")
	}
	for k, want := range map[oci.Kind]bool{oci.KindSBOM: true, oci.KindVEX: true, oci.KindImage: false, oci.KindSignature: false} {
		if hasContent(k) != want {
			t.Errorf("hasContent(%v)", k)
		}
	}

	v := newDocumentView("repo", ocispec.Descriptor{Digest: "sha256:0123456789abcdef"}, nil)
	if v.title() != "content" || v.count() != -1 || v.summary() != "" {
		t.Error("an unloaded document view")
	}
	v.update(&env{}, documentLoadedMsg{docs: singleDocument(&content.Document{Type: "cosign signature statement"})})
	v.setSize(80, 20)
	if out := v.render(); !strings.Contains(out, "cosign signature statement") || strings.Contains(out, "No ") {
		t.Errorf("statement without rows:\n%s", out)
	}
	v.update(&env{}, documentLoadedMsg{docs: singleDocument(&content.Document{Type: "SBOM", Table: content.Table{Item: "packages", Columns: []content.Column{{Title: "NAME"}}}})})
	if out := v.render(); !strings.Contains(out, "No packages.") {
		t.Errorf("empty SBOM:\n%s", out)
	}
	if v.update(&env{}, tea.KeyMsg{Type: tea.KeyTab}); v.title() != "packages" {
		t.Error("tab with one table should stay put")
	}
}

func TestManifestInfoCountsAttestationManifests(t *testing.T) {
	att := ocispec.Descriptor{Annotations: map[string]string{oci.AnnotationDockerReferenceType: "attestation-manifest"}}
	amd64 := ocispec.Descriptor{Platform: &ocispec.Platform{OS: "linux", Architecture: "amd64"}}
	for _, c := range []struct {
		manifests []ocispec.Descriptor
		want      string
	}{
		{[]ocispec.Descriptor{amd64, att}, "linux/amd64 (+1 attestation manifest)"},
		{[]ocispec.Descriptor{amd64, att, amd64, att}, "linux/amd64, linux/amd64 (+2 attestation manifests)"},
	} {
		if got := manifestInfo(&oci.Manifest{MediaType: ocispec.MediaTypeImageIndex, Manifests: c.manifests}); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestTabBar(t *testing.T) {
	labels := []string{"files", "values", "dependencies", "README"}
	if got := ansi.Strip(tabBar(labels, 1, 80)); got != "  files │ values │ dependencies │ README " {
		t.Errorf("all tabs: %q", got)
	}
	// Too narrow: the tabs around the current one, the rest marked.
	for current, want := range map[int]string{
		0: "  files │ values ›",
		2: " ‹ dependencies │ README ",
		3: " ‹ dependencies │ README ",
	} {
		if got := ansi.Strip(tabBar(labels, current, 32)); got != want {
			t.Errorf("tab %d at width 32: %q, want %q", current, got, want)
		}
	}
	// A label of its own wider than the room still shows.
	if got := ansi.Strip(tabBar([]string{"a", strings.Repeat("x", 40), "b"}, 1, 20)); !strings.Contains(got, strings.Repeat("x", 40)) || !strings.HasPrefix(got, " ‹") {
		t.Errorf("wide tab: %q", got)
	}
	// Labels come from registries, too.
	if got := ansi.Strip(tabBar([]string{"a\x1b[2J", "b"}, 0, 80)); !strings.Contains(got, "a␛[2J") {
		t.Errorf("control characters: %q", got)
	}
}
