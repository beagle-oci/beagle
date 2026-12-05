package ui

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/content"
	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

const vexRepo = "vex/app"

// vexReport is a Trivy report with three findings.
const vexReport = `{"SchemaVersion": 2, "ArtifactName": "vex/app", "Results": [{"Vulnerabilities": [
  {"VulnerabilityID": "CVE-2024-6119", "PkgName": "libssl3", "InstalledVersion": "3.3.1-r0", "Severity": "HIGH", "Title": "openssl: DoS",
   "PkgIdentifier": {"PURL": "pkg:apk/alpine/libssl3@3.3.1-r0"}},
  {"VulnerabilityID": "CVE-2024-0002", "PkgName": "zlib", "InstalledVersion": "1.3.1", "Severity": "MEDIUM", "Title": "zlib: overflow"},
  {"VulnerabilityID": "CVE-2026-0001", "PkgName": "musl", "InstalledVersion": "1.2.5-r0", "Severity": "CRITICAL", "Title": "musl: iconv"}]}]}`

// openVEX is an OpenVEX document with one statement.
func openVEX(vuln, product, status string) string {
	return fmt.Sprintf(`{"@context": "https://openvex.dev/ns/v0.2.0", "author": "test", "statements": [
	  {"vulnerability": {"name": %q}, "products": [{"@id": %q}], "status": %q}]}`, vuln, product, status)
}

// vexRegistry adds vex/app:v1, an index with one platform image. The image
// has a Trivy report, a report with only one finding, OpenVEX as a referrer,
// a cosign legacy .att tag with OpenVEX and a provenance layer, and an SPDX
// SBOM; the index has an OpenVEX attestation (a Sigstore bundle).
func vexRegistry(t *testing.T) *ocitest.Registry {
	t.Helper()
	r := ocitest.New()
	cfg := r.PushBlob(vexRepo, ocispec.MediaTypeImageConfig, []byte(`{"architecture":"amd64","os":"linux"}`))
	layer := r.PushBlob(vexRepo, ocispec.MediaTypeImageLayerGzip, []byte("vex"))
	img := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{layer}}
	img.SchemaVersion = 2
	amd64 := r.PushManifest(vexRepo, "", ocispec.MediaTypeImageManifest, img)
	amd64.Platform = &ocispec.Platform{OS: "linux", Architecture: "amd64"}
	idx := ocispec.Index{MediaType: ocispec.MediaTypeImageIndex, Manifests: []ocispec.Descriptor{amd64}}
	idx.SchemaVersion = 2
	index := r.PushManifest(vexRepo, "v1", ocispec.MediaTypeImageIndex, idx)

	ocitest.PushArtifact(r, vexRepo, amd64, "application/vnd.example.trivy+json", nil, "application/json", vexReport)
	one := strings.Replace(vexReport, `"CVE-2024-0002"`, `"CVE-2024-6119"`, 1)
	ocitest.PushArtifact(r, vexRepo, amd64, "application/vnd.example.trivy-single+json", nil, "application/json",
		`{"SchemaVersion": 2, "Results": [{"Vulnerabilities": [`+one[strings.Index(one, `{"VulnerabilityID"`):strings.Index(one, `},`)+1]+`]}]}`)
	ocitest.PushArtifact(r, vexRepo, amd64, "application/vnd.openvex+json", nil, "application/vnd.openvex+json",
		strings.Replace(openVEX("CVE-2024-6119", "pkg:oci/app@"+amd64.Digest.String(), "not_affected"), `"status"`, `"justification": "vulnerable_code_not_present", "status"`, 1))
	ocitest.PushArtifact(r, vexRepo, amd64, "application/spdx+json", nil, "application/spdx+json", testdata(t, "spdx.json"))

	// cosign attest: one DSSE envelope per layer, the predicate type noted.
	envelope := func(predicateType, predicate string) []byte {
		st := fmt.Sprintf(`{"_type": "https://in-toto.io/Statement/v1", "subject": [], "predicateType": %q, "predicate": %s}`, predicateType, predicate)
		b, err := json.Marshal(map[string]string{"payloadType": "application/vnd.in-toto+json", "payload": base64.StdEncoding.EncodeToString([]byte(st))})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	vexLayer := r.PushBlob(vexRepo, "application/vnd.dsse.envelope.v1+json", envelope("https://openvex.dev/ns/v0.2.0", openVEX("CVE-2026-0001", "pkg:oci/app", "under_investigation")))
	vexLayer.Annotations = map[string]string{oci.AnnotationPredicateType: "https://openvex.dev/ns/v0.2.0"}
	provLayer := r.PushBlob(vexRepo, "application/vnd.dsse.envelope.v1+json", envelope("https://slsa.dev/provenance/v1", openVEX("CVE-2024-0002", "pkg:oci/app", "fixed")))
	provLayer.Annotations = map[string]string{oci.AnnotationPredicateType: "https://slsa.dev/provenance/v1"}
	att := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{vexLayer, provLayer}}
	att.SchemaVersion = 2
	r.PushManifest(vexRepo, ocitest.DigestTag(amd64.Digest)+".att", ocispec.MediaTypeImageManifest, att)

	s := newSigstore(t)
	bundle := must(t)(s.AttestPredicate(index.Digest, "https://openvex.dev/ns/v0.2.0",
		json.RawMessage(openVEX("CVE-2024-0002", "pkg:apk/alpine/zlib@1.3.1", "fixed")), alice, issuer))
	ocitest.PushArtifact(r, vexRepo, index, bundleType, map[string]string{
		oci.AnnotationSigstoreContent:       "dsse-envelope",
		oci.AnnotationSigstorePredicateType: "https://openvex.dev/ns/v0.2.0",
	}, bundleType, string(bundle))
	return r
}

func TestVEXInReports(t *testing.T) {
	r := vexRegistry(t)
	h := newHarness(t, r, Options{Repository: vexRepo, Reference: "v1"})
	h.expect("index", "manifest(")
	h.key("r")
	h.expect("referrers", "referrers("+vexRepo+":v1)")
	h.key("/")
	h.typeText("example.trivy+json")
	h.key("enter")
	h.key("v")
	// VEX of the image (referrer and .att tag) and of the index apply.
	screen := h.expect("report", "findings(", "VEX:", "fixed 1, not_affected 1, under_investigation 1 (3 VEX documents)",
		"1 critical open, 2 resolved by VEX", "under_investigation", "<a>", "show 2 resolved by VEX")
	if strings.Contains(screen, "CVE-2024-6119") || strings.Contains(screen, "CVE-2024-0002") {
		t.Fatalf("resolved findings are shown:\n%s", screen)
	}
	h.key("a")
	screen = h.expect("resolved shown", "CVE-2024-6119", "not_affected: vulnerable_code_not_present", "CVE-2024-0002", "fixed", "hide resolved by VEX")
	if !strings.Contains(screen, "VEX ") {
		t.Errorf("no VEX column:\n%s", screen)
	}
	h.key("a")
	h.expect("hidden again", "show 2 resolved by VEX")

	// From the manifest view the report's subject counts, not the index.
	h = newHarness(t, r, Options{Repository: vexRepo, Reference: "v1"})
	h.expect("index", "manifest(")
	h.key("r")
	h.expect("referrers", "referrers(")
	h.key("/")
	h.typeText("example.trivy+json")
	h.key("enter", "enter")
	h.expect("report manifest", "Subject:")
	h.key("v")
	h.expect("report via manifest", "not_affected 1, under_investigation 1 (2 VEX documents)", "1 critical, 1 medium open, 1 resolved by VEX")

	// All findings resolved.
	h = newHarness(t, r, Options{Repository: vexRepo, Reference: "v1"})
	h.expect("index", "manifest(")
	h.key("r")
	h.expect("referrers", "referrers(")
	h.key("/")
	h.typeText("trivy-single")
	h.key("enter", "v")
	h.expect("all resolved", "No open findings: VEX resolves all 1 (a shows them).")
}

func TestVEXHelpers(t *testing.T) {
	if !isVEXType("https://openvex.dev/ns/v0.2.0") || !isVEXType("application/csaf+json") || isVEXType("https://slsa.dev/provenance/v1") {
		t.Error("isVEXType")
	}
	attestation := func(pt string) ocispec.Descriptor {
		return ocispec.Descriptor{ArtifactType: bundleType, Annotations: map[string]string{oci.AnnotationSigstorePredicateType: pt}}
	}
	for d, want := range map[*ocispec.Descriptor]vexCandidate{
		{ArtifactType: "application/spdx+json"}:            {},
		{ArtifactType: "application/vnd.cyclonedx+json"}:   {probe: true},
		{ArtifactType: "application/vnd.openvex+json"}:     {vex: true},
		{ArtifactType: "application/vnd.cncf.helm.config"}: {},
		ptr(attestation("https://slsa.dev/provenance/v1")): {},
		ptr(attestation("https://cyclonedx.org/bom")):      {probe: true},
		ptr(attestation("https://openvex.dev/ns/v0.2.0")):  {vex: true},
		ptr(attestation("https://cyclonedx.org/vex")):      {vex: true, probe: true},
	} {
		if got := mayHoldVEX(*d); got != want {
			t.Errorf("mayHoldVEX(%s %v) = %+v", d.ArtifactType, d.Annotations, got)
		}
	}
	big := ocispec.Descriptor{MediaType: "application/json", Size: maxVEXProbe + 1}
	small := ocispec.Descriptor{MediaType: "application/json", Size: 100}
	tar := ocispec.Descriptor{MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Size: 100}
	if wantLayer(vexCandidate{probe: true}, false, big) || !wantLayer(vexCandidate{probe: true}, false, small) ||
		!wantLayer(vexCandidate{vex: true}, false, big) || wantLayer(vexCandidate{vex: true}, false, tar) || wantLayer(vexCandidate{vex: true}, true, small) {
		t.Error("wantLayer")
	}
	img := digest.FromString("image")
	m := &oci.Manifest{Annotations: map[string]string{oci.AnnotationDockerReferenceDigest: img.String()}}
	if s, ok := documentSubject(m, ""); !ok || s != img {
		t.Errorf("BuildKit attestation subject %q", s)
	}
	if _, ok := documentSubject(&oci.Manifest{}, "v1"); ok {
		t.Error("a manifest without a subject")
	}
	root := &oci.TreeNode{Descriptor: ocispec.Descriptor{Digest: img}}
	child := &oci.TreeNode{}
	leaf := &oci.TreeNode{Descriptor: ocispec.Descriptor{Digest: digest.FromString("leaf")}}
	child.Children = []*oci.TreeNode{leaf}
	root.Children = []*oci.TreeNode{{}, child}
	if got := ancestors(root, leaf); len(got) != 1 || got[0] != img {
		t.Errorf("ancestors %v", got)
	}
	if ancestors(root, &oci.TreeNode{}) != nil || ancestors(nil, leaf) != nil {
		t.Error("ancestors of a node not in the tree")
	}
}

func ptr[T any](v T) *T { return &v }

func TestVEXError(t *testing.T) {
	doc := &content.Document{Fields: []content.Field{{Label: "Findings", Value: "1 high"}}}
	got := withVEXError(doc, errors.New("denied"))
	if len(doc.Fields) != 1 || got.Fields[1].Label != "VEX" || got.Fields[1].Value != "cannot read attached VEX: denied" {
		t.Errorf("without a VEX field: %+v", got.Fields)
	}
	got = withVEXError(got, errors.New("again"))
	if len(got.Fields) != 2 || !strings.HasSuffix(got.Fields[1].Value, "; cannot read attached VEX: again") {
		t.Errorf("with a VEX field: %+v", got.Fields)
	}
}
