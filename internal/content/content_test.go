package content

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parseOK(t *testing.T, data []byte) *Document {
	t.Helper()
	doc, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func fieldValue(doc *Document, label string) string {
	for _, f := range doc.Fields {
		if f.Label == label {
			return f.Value
		}
	}
	return ""
}

func column(doc *Document, row int, title string) string {
	for i, c := range doc.Columns {
		if c.Title == title {
			return doc.Rows[row].Cells[i]
		}
	}
	return "no column " + title
}

// statementOf wraps a predicate in an in-toto statement.
func statementOf(t *testing.T, predicateType string, predicate []byte) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []map[string]any{{"name": "app", "digest": map[string]string{"sha256": "abc"}}},
		"predicateType": predicateType,
		"predicate":     json.RawMessage(predicate),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// dsseOf wraps a payload in a DSSE envelope.
func dsseOf(payload []byte) []byte {
	b, _ := json.Marshal(map[string]any{
		"payloadType": "application/vnd.in-toto+json",
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []map[string]string{{"sig": "MEUCIQ"}},
	})
	return b
}

// bundleOf wraps a DSSE envelope in a Sigstore bundle.
func bundleOf(envelope []byte) []byte {
	b, _ := json.Marshal(map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{},
		"dsseEnvelope":         json.RawMessage(envelope),
	})
	return b
}

func TestSPDX(t *testing.T) {
	doc := parseOK(t, load(t, "spdx.json"))
	if doc.Type != "SBOM (SPDX 2.3)" || doc.Item != "packages" || len(doc.Rows) != 4 {
		t.Fatalf("type %q item %q rows %d", doc.Type, doc.Item, len(doc.Rows))
	}
	// Sorted by name; the declared license fills in for NOASSERTION.
	if got := column(doc, 0, "NAME"); got != "alpine" {
		t.Errorf("first package %q", got)
	}
	if got := column(doc, 1, "LICENSE"); got != "GPL-2.0-only" {
		t.Errorf("busybox license %q", got)
	}
	if got := column(doc, 2, "LICENSE"); got != "Apache-2.0" {
		t.Errorf("libcrypto3 license %q", got)
	}
	if got := column(doc, 3, "TYPE"); got != "apk" {
		t.Errorf("musl type %q", got)
	}
	if got := column(doc, 0, "TYPE"); got != "container" {
		t.Errorf("root package type %q", got)
	}
	if doc.Rows[3].Copy != "pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64" || doc.Rows[0].Copy != "alpine" {
		t.Errorf("copy values %q %q", doc.Rows[3].Copy, doc.Rows[0].Copy)
	}
	for label, want := range map[string]string{
		"Name":     "alpine:3.20",
		"Creators": "Organization: Anchore, Inc, Tool: syft-1.14.0",
		"Packages": "4",
		"Licenses": "Apache-2.0 1, GPL-2.0-only 1, MIT 1, 1 without",
	} {
		if got := fieldValue(doc, label); got != want {
			t.Errorf("%s = %q, want %q", label, got, want)
		}
	}
	for _, f := range doc.Fields {
		if f.Label == "Created" && f.Time.IsZero() {
			t.Error("created time not parsed")
		}
	}
}

func TestCycloneDX(t *testing.T) {
	doc := parseOK(t, load(t, "cyclonedx-1.6.json"))
	if doc.Type != "SBOM (CycloneDX 1.6)" || len(doc.Rows) != 3 {
		t.Fatalf("type %q rows %d", doc.Type, len(doc.Rows))
	}
	if got := column(doc, 0, "NAME"); got != "log4j-api" {
		t.Errorf("nested component first: %q", got)
	}
	if got := column(doc, 1, "NAME"); got != "org.apache.logging.log4j/log4j-core" {
		t.Errorf("group/name %q", got)
	}
	if got := column(doc, 1, "TYPE"); got != "maven" {
		t.Errorf("type from purl %q", got)
	}
	if got := column(doc, 0, "TYPE"); got != "library" {
		t.Errorf("type without purl %q", got)
	}
	if got := column(doc, 0, "LICENSE"); got != "Custom license" {
		t.Errorf("license name %q", got)
	}
	if fieldValue(doc, "Tools") != "syft 1.14.0" || fieldValue(doc, "Name") != "ghcr.io/example/app 1.0.0" {
		t.Errorf("fields %+v", doc.Fields)
	}

	old := parseOK(t, load(t, "cyclonedx-1.4.json"))
	if fieldValue(old, "Tools") != "trivy 0.56.1" || old.Type != "SBOM (CycloneDX 1.4)" {
		t.Errorf("CycloneDX 1.4 tools %q", fieldValue(old, "Tools"))
	}
	if got := cdxTools(json.RawMessage(`"nonsense"`)); got != "" {
		t.Errorf("invalid tools %q", got)
	}
}

func TestCycloneDX17Licenses(t *testing.T) {
	doc := parseOK(t, load(t, "cyclonedx-1.7.json"))
	if doc.Type != "SBOM (CycloneDX 1.7)" || len(doc.Rows) != 4 {
		t.Fatalf("type %q rows %d", doc.Type, len(doc.Rows))
	}
	licenses := map[string]string{}
	for i := range doc.Rows {
		licenses[column(doc, i, "NAME")] = column(doc, i, "LICENSE")
	}
	for name, want := range map[string]string{
		"libpq":       "PostgreSQL OR MIT",                    // concluded expression wins
		"readline":    "GPL-3.0-only",                         // concluded license wins
		"dual":        "(MIT OR Apache-2.0) AND BSD-3-Clause", // OR keeps its meaning
		"AES-256-GCM": "",
	} {
		if licenses[name] != want {
			t.Errorf("%s: license %q, want %q", name, licenses[name], want)
		}
	}
	if fieldValue(doc, "Tools") != "cdxgen 12.0.0" || fieldValue(doc, "Name") != "com.example/billing 3.1.0" {
		t.Errorf("fields %+v", doc.Fields)
	}
}

func TestCycloneDXVEX(t *testing.T) {
	doc := parseOK(t, load(t, "cyclonedx-vex.json"))
	if doc.Type != "VEX (CycloneDX 1.6)" || doc.Item != "statements" || len(doc.More) != 0 {
		t.Fatalf("type %q item %q, %d more tables", doc.Type, doc.Item, len(doc.More))
	}
	want := [][]string{
		{"CVE-2024-6119", "not_affected", "code_not_reachable", "pkg:apk/alpine/libssl3@3.3.1-r0"}, // BOM-Link into another BOM
		{"CVE-2025-26519", "affected", "update: Rebuild on musl 1.2.5-r9.", "acme/app 2.4.0"},
		{"CVE-2024-45337", "under_investigation", "", "gomod-crypto +1"},
		{"CVE-2023-0001", "not_affected", "false_positive", "acme/app 2.4.0"},
		{"CVE-2023-0002", "fixed", "update", "acme/app 2.4.0"},
		{"CVE-2023-0003", "fixed", "Fixed in 2.4.1.", "acme/app 2.4.0"},
		{"CVE-2023-0004", "not_affected", "", "acme/app 2.4.0"}, // no analysis: the affected versions say
		{"CVE-2023-0005", "unknown", "Upgrade to 2.5.", "acme/app 2.4.0"},
		{"CVE-2023-0006", "affected", "", "acme/app 2.4.0"},
	}
	if len(doc.Rows) != len(want) {
		t.Fatalf("%d rows, want %d", len(doc.Rows), len(want))
	}
	for i, w := range want {
		if strings.Join(doc.Rows[i].Cells, "|") != strings.Join(w, "|") {
			t.Errorf("row %d = %q, want %q", i, doc.Rows[i].Cells, w)
		}
	}
	if doc.Rows[1].Severity != "high" || doc.Rows[2].Severity != "medium" || doc.Rows[0].Copy != "CVE-2024-6119" {
		t.Error("VEX status colors or copy value")
	}
	if fieldValue(doc, "Name") != "acme/app 2.4.0" ||
		fieldValue(doc, "Statements") != "affected 2, fixed 2, not_affected 3, under_investigation 1, unknown 1" ||
		fieldValue(doc, "Packages") != "" {
		t.Errorf("fields %+v", doc.Fields)
	}
}

func TestCycloneDXWithVulnerabilities(t *testing.T) {
	// Trivy's CycloneDX output: components plus vulnerabilities without an
	// analysis, as a second table.
	doc := parseOK(t, load(t, "cyclonedx-trivy.json"))
	if doc.Type != "SBOM (CycloneDX 1.6)" || doc.Item != "packages" || len(doc.Rows) != 4 || len(doc.More) != 1 {
		t.Fatalf("type %q item %q rows %d, %d more tables", doc.Type, doc.Item, len(doc.Rows), len(doc.More))
	}
	if tables := doc.Tables(); len(tables) != 2 || tables[1].Item != "findings" {
		t.Fatalf("tables %+v", tables)
	}
	want := [][]string{
		{"CVE-2020-9548", "critical", "com.fasterxml.jackson.core/jackson-databind", "2.9.1", "2.9.10.4"},
		{"CVE-2020-8165", "high", "activerecord", "6.0.2.1", "6.0.3.1"},
		{"CVE-2020-8165", "high", "activesupport", "6.0.2.1", "6.0.3.1, 5.2.4.3"},
		{"CVE-2024-6119", "high", "libssl3", "3.3.1-r0", "3.3.2-r0"},
		{"CVE-2025-0002", "low", "", "", ""},
		{"CVE-2025-0001", "unknown", "pkg:golang/stdlib@1.22.0", "1.22.0", ""},
	}
	findings := doc.More[0].Rows
	if len(findings) != len(want) {
		t.Fatalf("%d findings, want %d", len(findings), len(want))
	}
	for i, w := range want {
		if got := strings.Join(findings[i].Cells[:5], "|"); got != strings.Join(w, "|") {
			t.Errorf("finding %d = %s, want %q", i, got, w)
		}
	}
	if title := findings[3].Cells[5]; !strings.HasPrefix(title, "Applications performing certificate name checks (e.g.,") {
		t.Errorf("title %q", title)
	}
	if fieldValue(doc, "Findings") != "1 critical, 3 high, 1 low, 1 unknown" || fieldValue(doc, "Packages") != "4" ||
		fieldValue(doc, "Tools") != "trivy 0.58.1" {
		t.Errorf("fields %+v", doc.Fields)
	}

	// The same vulnerabilities without components: a report on its own.
	var bom map[string]any
	if err := json.Unmarshal(load(t, "cyclonedx-trivy.json"), &bom); err != nil {
		t.Fatal(err)
	}
	delete(bom, "components")
	data, _ := json.Marshal(bom)
	report := parseOK(t, data)
	if report.Type != "Vulnerability report (CycloneDX 1.6)" || report.Item != "findings" || len(report.Rows) != 6 ||
		fieldValue(report, "Name") != "ghcr.io/example/app:2.4.0" {
		t.Errorf("report %q %q rows %d %+v", report.Type, report.Item, len(report.Rows), report.Fields)
	}
	if report.Rows[0].Cells[2] != "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.1" {
		t.Errorf("unresolved reference %q", report.Rows[0].Cells[2])
	}
}

func TestLicenseSummary(t *testing.T) {
	var pkgs []pkg
	for i, l := range []string{"A", "A", "B", "C", "D", "E", "F", "G", ""} {
		pkgs = append(pkgs, pkg{name: string(rune('a' + i)), license: l})
	}
	if got := licenseSummary(pkgs); got != "A 2, B 1, C 1, D 1, E 1, 2 more, 1 without" {
		t.Errorf("summary %q", got)
	}
	if got := licenseSummary(nil); got != "none" {
		t.Errorf("empty summary %q", got)
	}
}

func TestProvenance(t *testing.T) {
	doc := parseOK(t, load(t, "slsa-v1-github.json"))
	if doc.Type != "Provenance (SLSA v1)" || doc.Item != "materials" || len(doc.Rows) != 1 {
		t.Fatalf("type %q rows %d", doc.Type, len(doc.Rows))
	}
	for label, want := range map[string]string{
		"Predicate":  "https://slsa.dev/provenance/v1",
		"Subject":    "beagle_linux_amd64.tar.gz sha256:6c3fb1a8f4b2d0e9c7a6b5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4 and 1 more",
		"Builder":    "https://github.com/beagle-oci/beagle/.github/workflows/release.yml@refs/tags/v0.3.0",
		"Source":     "https://github.com/beagle-oci/beagle refs/tags/v0.3.0",
		"Workflow":   ".github/workflows/release.yml",
		"Commit":     "7ab9421f0e1d2c3b4a5968778695a4b3c2d1e0f9",
		"Invocation": "https://github.com/beagle-oci/beagle/actions/runs/12345/attempts/1",
	} {
		if got := fieldValue(doc, label); got != want {
			t.Errorf("%s = %q, want %q", label, got, want)
		}
	}
	if got := column(doc, 0, "DIGEST"); got != "gitCommit:7ab9421f0e1d" {
		t.Errorf("material digest %q", got)
	}

	old := parseOK(t, load(t, "slsa-v02-buildkit.json"))
	if old.Type != "Provenance (SLSA v0.2)" || len(old.Rows) != 2 {
		t.Fatalf("v0.2 type %q rows %d", old.Type, len(old.Rows))
	}
	for label, want := range map[string]string{
		"Builder":     "https://github.com/example/app/actions/runs/999",
		"Source":      "https://github.com/example/app.git#main @ abcdef0123456789abcdef0123456789abcdef01",
		"Entry point": "Dockerfile",
		"Platform":    "linux/amd64",
		"Invocation":  "x1y2z3",
		"Started":     "2026-11-22T09:00:00Z",
	} {
		if got := fieldValue(old, label); got != want {
			t.Errorf("v0.2 %s = %q, want %q", label, got, want)
		}
	}

	bk := parseOK(t, statementOf(t, "https://slsa.dev/provenance/v1",
		[]byte(`{"buildDefinition":{"buildType":"https://mobyproject.org/buildkit@v1","externalParameters":{"configSource":{"uri":"https://github.com/x/y.git","path":"Dockerfile"}}}}`)))
	if got := fieldValue(bk, "Config"); got != "https://github.com/x/y.git Dockerfile" {
		t.Errorf("BuildKit v1 config %q", got)
	}
	if _, err := Parse(statementOf(t, "https://slsa.dev/provenance/v1", []byte(`[]`))); err == nil {
		t.Error("malformed v1 provenance should fail")
	}
	if _, err := Parse(statementOf(t, "https://slsa.dev/provenance/v0.2", []byte(`[]`))); err == nil {
		t.Error("malformed v0.2 provenance should fail")
	}
}

func TestSARIF(t *testing.T) {
	doc := parseOK(t, load(t, "sarif-trivy.json"))
	if doc.Type != "Vulnerability report (SARIF 2.1.0)" || doc.Item != "findings" || len(doc.Rows) != 3 {
		t.Fatalf("type %q rows %d", doc.Type, len(doc.Rows))
	}
	// Sorted by severity; the rule index fills in a missing rule ID.
	want := [][]string{
		{"CVE-2026-0001", "critical", "musl", "1.2.5-r0", ""},
		{"CVE-2024-6119", "high", "libssl3", "3.3.1-r0", "3.3.2-r0"},
		{"CVE-2024-9143", "low", "libcrypto3", "3.3.2-r0", "3.3.2-r1"},
	}
	for i, w := range want {
		got := doc.Rows[i].Cells[:5]
		if strings.Join(got, "|") != strings.Join(w, "|") || doc.Rows[i].Severity != w[1] || doc.Rows[i].Copy != w[0] {
			t.Errorf("row %d = %v (severity %q), want %v", i, got, doc.Rows[i].Severity, w)
		}
	}
	if fieldValue(doc, "Scanner") != "Trivy 0.56.1" || fieldValue(doc, "Findings") != "1 critical, 1 high, 1 low" {
		t.Errorf("fields %+v", doc.Fields)
	}

	grype := parseOK(t, load(t, "sarif-grype.json"))
	if got := grype.Rows[0].Cells[:4]; strings.Join(got, "|") != "CVE-2024-45490-expat|medium|expat|2.6.2-r0" {
		t.Errorf("grype row %v", got)
	}
	if grype.Rows[1].Severity != "medium" {
		t.Errorf("severity from the SARIF level: %q", grype.Rows[1].Severity)
	}
}

func TestSARIFSeverity(t *testing.T) {
	for _, c := range []struct {
		score, level, want string
	}{
		{"9.1", "", "critical"}, {"7", "", "high"}, {"4.0", "", "medium"}, {"0.1", "", "low"}, {"0", "", "unknown"},
		{"", "error", "high"}, {"", "warning", "medium"}, {"", "note", "low"}, {"", "none", "unknown"},
	} {
		var r sarifRule
		r.Properties.SecuritySeverity = flexString(c.score)
		if got := sarifSeverity(r, "", c.level); got != c.want {
			t.Errorf("score %q level %q: %q, want %q", c.score, c.level, got, c.want)
		}
	}
	for in, want := range map[string]string{"CRITICAL": "critical", "Moderate": "medium", "negligible": "low", "weird": "unknown"} {
		if got := normalizeSeverity(in); got != want {
			t.Errorf("normalizeSeverity(%q) = %q", in, got)
		}
	}
	var f flexString
	if err := f.UnmarshalJSON([]byte(`{}`)); err == nil {
		t.Error("an object is no severity")
	}
}

func TestTrivyAndCosignVuln(t *testing.T) {
	doc := parseOK(t, load(t, "trivy.json"))
	if doc.Type != "Vulnerability report (Trivy JSON)" || len(doc.Rows) != 2 {
		t.Fatalf("type %q rows %d", doc.Type, len(doc.Rows))
	}
	if doc.Rows[0].Severity != "high" || doc.Rows[1].Severity != "medium" || fieldValue(doc, "Artifact") != "ghcr.io/example/app:1.0.0" {
		t.Errorf("rows %v fields %+v", doc.Rows, doc.Fields)
	}

	predicate, _ := json.Marshal(map[string]any{
		"scanner":  map[string]any{"uri": "pkg:github/aquasecurity/trivy@0.56.1", "version": "0.56.1", "result": json.RawMessage(load(t, "trivy.json"))},
		"metadata": map[string]any{"scanFinishedOn": "2026-11-23T07:31:00Z"},
	})
	att := parseOK(t, bundleOf(dsseOf(statementOf(t, predicateCosignVuln, predicate))))
	if len(att.Rows) != 2 || fieldValue(att, "Scanner") != "pkg:github/aquasecurity/trivy@0.56.1" || fieldValue(att, "Scanned") != "2026-11-23T07:31:00Z" {
		t.Errorf("cosign vuln attestation: rows %d fields %+v", len(att.Rows), att.Fields)
	}
	if fieldValue(att, "Predicate") != predicateCosignVuln {
		t.Error("statement fields missing")
	}
	empty := parseOK(t, statementOf(t, predicateCosignVuln, []byte(`{"scanner":{"uri":"x","version":"1.0","result":{"unknown":true}}}`)))
	if empty.Type != "Vulnerability report" || len(empty.Rows) != 0 || fieldValue(empty, "Scanner") != "x 1.0" {
		t.Errorf("unknown scanner result: %+v", empty)
	}
	if _, err := Parse(statementOf(t, predicateCosignVuln, []byte(`[]`))); err == nil {
		t.Error("malformed vuln predicate should fail")
	}
}

func TestOpenVEX(t *testing.T) {
	doc := parseOK(t, load(t, "openvex.json"))
	if doc.Type != "VEX (OpenVEX v0.2.0)" || len(doc.Rows) != 3 {
		t.Fatalf("type %q rows %d", doc.Type, len(doc.Rows))
	}
	want := [][]string{
		{"CVE-2024-6119", "not_affected", "vulnerable_code_not_in_execute_path", "pkg:oci/app@sha256%3Aabc +1"},
		{"CVE-2026-0001", "affected", "Update musl", "pkg:oci/app@sha256%3Aabc"},
		{"CVE-2026-0002", "under_investigation", "", ""},
	}
	for i, w := range want {
		if strings.Join(doc.Rows[i].Cells, "|") != strings.Join(w, "|") {
			t.Errorf("row %d = %v, want %v", i, doc.Rows[i].Cells, w)
		}
	}
	if doc.Rows[1].Severity != "high" || doc.Rows[2].Severity != "medium" || doc.Rows[0].Severity != "" {
		t.Error("VEX status colors")
	}
	if got := fieldValue(doc, "Statements"); got != "affected 1, not_affected 1, under_investigation 1" {
		t.Errorf("statements %q", got)
	}

	old := parseOK(t, load(t, "openvex-0.0.1.json"))
	if strings.Join(old.Rows[0].Cells, "|") != "CVE-2023-1234|fixed|patched|pkg:oci/app@sha256%3Aabc" {
		t.Errorf("OpenVEX 0.0.1 row %v", old.Rows[0].Cells)
	}
	att := parseOK(t, statementOf(t, "https://openvex.dev/ns/v0.2.0", load(t, "openvex.json")))
	if len(att.Rows) != 3 {
		t.Error("OpenVEX attestation")
	}
}

func TestCSAF(t *testing.T) {
	doc := parseOK(t, load(t, "csaf-vex.json"))
	if doc.Type != "VEX (CSAF 2.0)" || doc.Item != "statements" {
		t.Fatalf("type %q item %q", doc.Type, doc.Item)
	}
	want := [][]string{
		{"CVE-2024-6119", "not_affected", "vulnerable_code_not_in_execute_path", "acme/app 2.4.0 with openssl 3.3.1-r0"},
		{"CVE-2024-6119", "not_affected", "component_not_present", "acme/app 2.4.1"},
		{"CVE-2025-26519", "affected", "vendor_fix: Update to acme/app 2.4.1.", "acme/app 2.4.0 with musl 1.2.5-r0"},
		{"CVE-2025-26519", "fixed", "vendor_fix: Fixed in acme/app 2.4.1, which ships musl 1.2.5-r9.", "acme/app 2.4.1 with musl 1.2.5-r9"},
		{"CVE-2024-45337", "under_investigation", "", "acme/app 2.4.0 +1"},
		{"ACME-2026-0007", "not_affected", "The endpoint is disabled in container builds.", "acme/app 2.4.0 +1"},
		{"Weak default TLS ciphers", "affected", "", "app-2.3.0 +1"},
		{"Weak default TLS ciphers", "recommended", "", "acme/app 2.4.1"},
	}
	if len(doc.Rows) != len(want) {
		t.Fatalf("%d rows, want %d", len(doc.Rows), len(want))
	}
	for i, w := range want {
		if strings.Join(doc.Rows[i].Cells, "|") != strings.Join(w, "|") {
			t.Errorf("row %d = %q, want %q", i, doc.Rows[i].Cells, w)
		}
		if doc.Rows[i].Copy != w[0] {
			t.Errorf("row %d copies %q", i, doc.Rows[i].Copy)
		}
	}
	if doc.Rows[2].Severity != "high" || doc.Rows[4].Severity != "medium" || doc.Rows[3].Severity != "" {
		t.Error("VEX status colors")
	}
	for label, value := range map[string]string{
		"Publisher":  "ACME PSIRT",
		"Title":      "VEX for acme/app 2.4",
		"Advisory":   "ACME-VEX-2026-0042 version 3",
		"Statements": "affected 2, fixed 1, not_affected 3, recommended 1, under_investigation 1",
	} {
		if got := fieldValue(doc, label); got != value {
			t.Errorf("%s = %q, want %q", label, got, value)
		}
	}
	for _, f := range doc.Fields {
		if f.Label == "Released" && !f.Time.Equal(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)) {
			t.Errorf("released %v", f.Time)
		}
	}

	// Security advisories share the model; without a predicate type of its
	// own, CSAF in an attestation is recognized by its content.
	advisory := `{"document":{"category":"csaf_security_advisory","csaf_version":"2.0","title":"Advisory",
		"aggregate_severity":{"text":"Important"},"tracking":{"id":"RHSA-2026:0042","version":"2","status":"interim"}},
		"product_tree":{"full_product_names":[{"name":"Product P","product_id":"p"}]},
		"vulnerabilities":[{"cve":"CVE-2026-1","product_status":{"fixed":["p"]},
		"remediations":[{"category":"vendor_fix","url":"https://example.com/fix","product_ids":["p"]}]}]}`
	adv := parseOK(t, statementOf(t, "https://example.com/csaf", []byte(advisory)))
	if adv.Type != "Security advisory (CSAF 2.0)" || fieldValue(adv, "Predicate") != "https://example.com/csaf" ||
		fieldValue(adv, "Advisory") != "RHSA-2026:0042 version 2 (interim)" || fieldValue(adv, "Severity") != "Important" {
		t.Errorf("advisory %q %+v", adv.Type, adv.Fields)
	}
	if strings.Join(adv.Rows[0].Cells, "|") != "CVE-2026-1|fixed|vendor_fix: https://example.com/fix|Product P" {
		t.Errorf("advisory row %q", adv.Rows[0].Cells)
	}

	base := parseOK(t, []byte(`{"document":{"category":"csaf_base","csaf_version":"2.0"}}`))
	if base.Type != "CSAF 2.0 csaf_base" || len(base.Rows) != 0 || fieldValue(base, "Statements") != "none" {
		t.Errorf("base %q %+v", base.Type, base.Fields)
	}
	for _, doc := range []string{`{"document":{"csaf_version":"1.2"}}`, `{"document":"csaf"}`} {
		if _, err := Parse([]byte(doc)); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: %v", doc, err)
		}
	}
}

func TestWrappers(t *testing.T) {
	spdx := load(t, "spdx.json")
	stmt := statementOf(t, "https://spdx.dev/Document", spdx)
	for name, data := range map[string][]byte{
		"statement":      stmt,
		"dsse":           dsseOf(stmt),
		"bundle":         bundleOf(dsseOf(stmt)),
		"base64url dsse": []byte(`{"payloadType":"x","payload":"` + base64.RawURLEncoding.EncodeToString(stmt) + `"}`),
	} {
		t.Run(name, func(t *testing.T) {
			doc := parseOK(t, data)
			if doc.Type != "SBOM (SPDX 2.3)" || len(doc.Rows) != 4 || fieldValue(doc, "Predicate") != "https://spdx.dev/Document" {
				t.Fatalf("type %q rows %d fields %+v", doc.Type, len(doc.Rows), doc.Fields)
			}
			if fieldValue(doc, "Subject") != "app sha256:abc" {
				t.Errorf("subject %q", fieldValue(doc, "Subject"))
			}
		})
	}
	cdx := parseOK(t, statementOf(t, "https://cyclonedx.org/bom/v1.6", load(t, "cyclonedx-1.6.json")))
	if cdx.Type != "SBOM (CycloneDX 1.6)" {
		t.Errorf("CycloneDX attestation %q", cdx.Type)
	}
	sig := parseOK(t, statementOf(t, predicateCosignSign, []byte(`{}`)))
	if sig.Type != "cosign signature statement" || len(sig.Rows) != 0 {
		t.Errorf("signature statement %+v", sig)
	}
}

func TestGenericPredicate(t *testing.T) {
	doc := parseOK(t, statementOf(t, "https://example.com/custom/v1",
		[]byte(`{"b":{"list":[1,"two",null]},"a":true,"n":12345678901234567890}`)))
	if doc.Type != "in-toto statement" {
		t.Fatalf("type %q", doc.Type)
	}
	var got []string
	for _, r := range doc.Rows {
		got = append(got, r.Cells[0]+"="+r.Cells[1])
	}
	if want := "a=true b.list[0]=1 b.list[1]=two b.list[2]=null n=12345678901234567890"; strings.Join(got, " ") != want {
		t.Errorf("rows %q", strings.Join(got, " "))
	}
	if len(genericPredicate(json.RawMessage(`{`)).Rows) != 0 {
		t.Error("broken predicate should have no rows")
	}
	var big []string
	for range maxGenericRows + 10 {
		big = append(big, "1")
	}
	if n := len(genericPredicate(json.RawMessage("[" + strings.Join(big, ",") + "]")).Rows); n != maxGenericRows {
		t.Errorf("rows capped at %d, got %d", maxGenericRows, n)
	}
}

func TestParseErrors(t *testing.T) {
	for name, c := range map[string]struct {
		data string
		want error
	}{
		"not JSON":          {"hello", ErrUnsupported},
		"unknown JSON":      {`{"hello":"world"}`, ErrUnsupported},
		"message signature": {`{"mediaType":"x","messageSignature":{}}`, ErrNoContent},
		"array":             {`[1,2]`, ErrUnsupported},
	} {
		if _, err := Parse([]byte(c.data)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	for name, data := range map[string]string{
		"bad payload":   `{"payloadType":"x","payload":"!!!"}`,
		"bad statement": `{"_type":"https://in-toto.io/Statement/v1","subject":"x"}`,
		"bad SPDX":      `{"spdxVersion":"SPDX-2.3","packages":{}}`,
		"bad CycloneDX": `{"bomFormat":"CycloneDX","components":{}}`,
		"bad SARIF":     `{"version":"2.1.0","runs":{}}`,
		"bad Trivy":     `{"SchemaVersion":2,"Results":{}}`,
		"bad OpenVEX":   `{"@context":"https://openvex.dev/ns","statements":{}}`,
		"bad CSAF":      `{"document":{"csaf_version":"2.0"},"vulnerabilities":{}}`,
	} {
		if _, err := Parse([]byte(data)); err == nil {
			t.Errorf("%s should fail", name)
		}
	}
	// Wrappers inside wrappers end somewhere.
	data := []byte(`{"spdxVersion":"SPDX-2.3"}`)
	for range maxDepth + 2 {
		data = dsseOf(data)
	}
	if _, err := Parse(data); err == nil || !strings.Contains(err.Error(), "too deeply") {
		t.Errorf("deep nesting: %v", err)
	}
	if parseTime("yesterday") != (parseTime("")) || !parseTime("yesterday").IsZero() {
		t.Error("invalid times are zero")
	}
	if purlType("npm:left-pad") != "" {
		t.Error("no purl, no type")
	}
	if (material{}).digest() != "" {
		t.Error("material without digest")
	}
}
