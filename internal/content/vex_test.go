package content

import (
	"slices"
	"strings"
	"testing"
)

// trivyReport has findings with and without purls.
const trivyReport = `{
  "SchemaVersion": 2,
  "ArtifactName": "registry.example/app:1.0",
  "Results": [{"Target": "app", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-2024-6119", "PkgName": "libssl3", "InstalledVersion": "3.3.1-r0", "Severity": "HIGH", "Title": "openssl: DoS",
     "PkgIdentifier": {"PURL": "pkg:apk/alpine/libssl3@3.3.1-r0?arch=x86_64&distro=3.20.3"}},
    {"VulnerabilityID": "CVE-2024-0002", "PkgName": "zlib", "InstalledVersion": "1.3.1", "Severity": "MEDIUM", "Title": "zlib"},
    {"VulnerabilityID": "CVE-2026-0001", "PkgName": "musl", "InstalledVersion": "1.2.5-r0", "Severity": "CRITICAL", "Title": "musl",
     "PkgIdentifier": {"PURL": "pkg:apk/alpine/musl@1.2.5-r0"}},
    {"VulnerabilityID": "CVE-2026-0003", "PkgName": "busybox", "InstalledVersion": "1.36.1-r29", "Severity": "LOW", "Title": "busybox"},
    {"VulnerabilityID": "GHSA-abcd-efgh-ijkl", "PkgName": "golang.org/x/net", "InstalledVersion": "v0.20.0", "Severity": "MEDIUM", "Title": "x/net",
     "PkgIdentifier": {"PURL": "pkg:golang/golang.org/x/net@v0.20.0"}}
  ]}]
}`

const appVEX = `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "author": "Security Team",
  "timestamp": "2026-11-24T12:00:00Z",
  "statements": [
    {"vulnerability": {"name": "CVE-2024-6119"},
     "products": [{"@id": "pkg:oci/app@sha256%3Aaaa", "subcomponents": [{"@id": "pkg:apk/alpine/libssl3"}]}],
     "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"},
    {"vulnerability": {"name": "CVE-2024-0002"}, "products": [{"@id": "pkg:apk/alpine/zlib@1.3.1"}], "status": "fixed"},
    {"vulnerability": {"name": "CVE-2024-0002"}, "products": [{"@id": "pkg:apk/alpine/zlib@1.3.1"}], "status": "under_investigation",
     "timestamp": "2026-11-01T00:00:00Z"},
    {"vulnerability": {"name": "CVE-2026-0001"}, "products": [{"@id": "https://example.com/products/app"}], "status": "affected",
     "action_statement": "Update musl"},
    {"vulnerability": {"name": "CVE-2026-0003"}, "products": [{"@id": "pkg:oci/app", "subcomponents": [{"@id": "pkg:apk/alpine/busybox@1.36.0-r0"}]}],
     "status": "not_affected", "justification": "component_not_present"},
    {"vulnerability": {"name": "CVE-2024-45288", "aliases": ["GHSA-abcd-efgh-ijkl"]}, "status": "not_affected",
     "justification": "inline_mitigations_already_exist"},
    {"vulnerability": {"name": "CVE-2026-9999"}, "status": "recommended"}
  ]
}`

// vexColumn checks the VEX column of the findings table of doc and returns
// its rows by ID.
func vexColumn(t *testing.T, doc *Document) map[string]Row {
	t.Helper()
	tables := doc.Tables()
	tbl := tables[slices.IndexFunc(tables, func(t Table) bool { return t.Item == "findings" })]
	i := slices.IndexFunc(tbl.Columns, func(c Column) bool { return c.Title == "VEX" })
	if i < 0 || tbl.Columns[i+1].Title != "TITLE" {
		t.Fatalf("columns %+v", tbl.Columns)
	}
	rows := map[string]Row{}
	for _, r := range tbl.Rows {
		if len(r.Cells) != len(tbl.Columns) {
			t.Fatalf("row %q does not fit the columns", r.Cells)
		}
		rows[r.Cells[0]] = r
	}
	return rows
}

func TestApplyOpenVEX(t *testing.T) {
	report := parseOK(t, []byte(trivyReport))
	vex := parseOK(t, []byte(appVEX))
	if !report.HasFindings() || report.HasStatements() || !vex.HasStatements() || vex.HasFindings() {
		t.Fatal("findings and statements")
	}
	doc := ApplyVEX(report, []*Document{vex}, "sha256:aaa", "sha256:index")
	rows := vexColumn(t, doc)
	vexIndex := slices.IndexFunc(doc.Columns, func(c Column) bool { return c.Title == "VEX" })
	for id, want := range map[string]string{
		"CVE-2024-6119":       "not_affected: vulnerable_code_not_in_execute_path",
		"CVE-2024-0002":       "fixed", // the newer statement wins
		"CVE-2026-0001":       "affected: Update musl",
		"CVE-2026-0003":       "", // another busybox version
		"GHSA-abcd-efgh-ijkl": "not_affected: inline_mitigations_already_exist",
	} {
		if got := rows[id].Cells[vexIndex]; got != want {
			t.Errorf("%s: VEX %q, want %q", id, got, want)
		}
	}
	if !rows["CVE-2024-6119"].Resolved() || !rows["CVE-2024-0002"].Resolved() || rows["CVE-2026-0001"].Resolved() || rows["CVE-2026-0003"].Resolved() {
		t.Error("resolved findings")
	}
	if got := fieldValue(doc, "Findings"); got != "1 critical, 1 low open, 3 resolved by VEX" {
		t.Errorf("findings %q", got)
	}
	if got := fieldValue(doc, "VEX"); got != "affected 1, fixed 1, not_affected 2 (1 VEX document)" {
		t.Errorf("VEX %q", got)
	}
	// The report itself is unchanged.
	if len(report.Columns) != 6 || len(report.Rows[0].Cells) != 6 || fieldValue(report, "VEX") != "" {
		t.Error("ApplyVEX changed the report")
	}

	// A statement pinned to another image does not apply.
	other := vexColumn(t, ApplyVEX(report, []*Document{vex}, "sha256:bbb"))
	if other["CVE-2024-6119"].VEX != "" || other["CVE-2024-0002"].VEX != "fixed" {
		t.Errorf("other image: %q %q", other["CVE-2024-6119"].VEX, other["CVE-2024-0002"].VEX)
	}
	// Without known subjects, digests are not checked.
	if any := vexColumn(t, ApplyVEX(report, []*Document{vex})); any["CVE-2024-6119"].VEX != "not_affected" {
		t.Error("unknown subject")
	}

	// Without statements nothing changes.
	if ApplyVEX(report, nil) != report || ApplyVEX(vex, []*Document{vex}) != vex {
		t.Error("nothing to apply")
	}
	none := ApplyVEX(report, []*Document{parseOK(t, load(t, "openvex-0.0.1.json")), vex}, "sha256:zzz")
	if got := fieldValue(none, "VEX"); !strings.HasSuffix(got, "(2 VEX documents)") {
		t.Errorf("two documents: %q", got)
	}
	unrelated := parseOK(t, []byte(`{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "status": "fixed"}]}`))
	if doc := ApplyVEX(report, []*Document{unrelated}); fieldValue(doc, "VEX") != "no statement covers these findings (1 VEX document)" || len(doc.Columns) != 6 {
		t.Errorf("unrelated VEX: %q %+v", fieldValue(doc, "VEX"), doc.Columns)
	}
}

func TestApplyVEXToGrypeSARIF(t *testing.T) {
	report := parseOK(t, load(t, "sarif-grype.json"))
	vex := parseOK(t, []byte(`{"@context": "https://openvex.dev/ns", "statements": [
	  {"vulnerability": "CVE-2024-45490", "products": ["pkg:oci/app"], "subcomponents": ["pkg:apk/alpine/expat@2.6.2-r0"], "status": "not_affected",
	   "justification": "vulnerable_code_not_present"}]}`))
	doc := ApplyVEX(report, []*Document{vex})
	rows := vexColumn(t, doc)
	if r := rows["CVE-2024-45490-expat"]; !r.Resolved() {
		t.Errorf("Grype finding %q", r.Cells)
	}
	if !strings.Contains(fieldValue(doc, "Findings"), "1 resolved by VEX") {
		t.Errorf("findings %q", fieldValue(doc, "Findings"))
	}
}

func TestApplyCycloneDXVEX(t *testing.T) {
	report := parseOK(t, load(t, "cyclonedx-trivy.json"))
	vex := parseOK(t, load(t, "cyclonedx-vex.json"))
	doc := ApplyVEX(report, []*Document{vex})
	rows := vexColumn(t, doc)
	// The BOM-Link names libssl3 by purl, qualifiers aside.
	if r := rows["CVE-2024-6119"]; r.VEX != "not_affected" || !strings.Contains(r.Cells[5], "code_not_reachable") {
		t.Errorf("libssl3: %q", r.Cells)
	}
	if rows["CVE-2020-9548"].VEX != "" {
		t.Error("jackson-databind has no statement")
	}

	// The packages of the SBOM stay as they are.
	if len(doc.Columns) != len(report.Columns) || fieldValue(doc, "Findings") != "1 critical, 2 high, 1 low, 1 unknown open, 1 resolved by VEX" {
		t.Errorf("SBOM %+v %q", doc.Columns, fieldValue(doc, "Findings"))
	}
}

func TestApplyCSAFVEX(t *testing.T) {
	report := parseOK(t, []byte(`{"SchemaVersion": 2, "Results": [{"Vulnerabilities": [
	  {"VulnerabilityID": "CVE-2025-26519", "PkgName": "musl", "InstalledVersion": "1.2.5-r0", "Severity": "CRITICAL"},
	  {"VulnerabilityID": "CVE-2024-6119", "PkgName": "openssl", "InstalledVersion": "3.3.1-r0", "Severity": "HIGH",
	   "PkgIdentifier": {"PURL": "pkg:apk/alpine/openssl@3.3.1-r0"}},
	  {"VulnerabilityID": "CVE-2024-45337", "PkgName": "golang.org/x/crypto", "InstalledVersion": "v0.30.0", "Severity": "HIGH"}]}]}`))
	vex := parseOK(t, load(t, "csaf-vex.json"))
	app240 := "sha256:6f1c0a7d9e2b4c8a1f3e5d7b9c0a2e4f6b8d0c1e3a5f7b9d2c4e6a8f0b1d3c5e"
	rows := vexColumn(t, ApplyVEX(report, []*Document{vex}, app240))
	for id, want := range map[string]string{
		// known_affected for musl 1.2.5-r0 in 2.4.0; fixed only for r9.
		"CVE-2025-26519": "affected",
		"CVE-2024-6119":  "not_affected",
		// under investigation for app 2.4.0 (pinned by purl); 2.4.1 is
		// known by name only and does not count.
		"CVE-2024-45337": "under_investigation",
	} {
		if got := rows[id].VEX; got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
	// Nothing in it is about another image.
	if got := fieldValue(ApplyVEX(report, []*Document{vex}, "sha256:other"), "VEX"); !strings.HasPrefix(got, "no statement covers") {
		t.Errorf("another image: %q", got)
	}
}

func TestPurl(t *testing.T) {
	for in, want := range map[string]purl{
		"pkg:apk/alpine/libssl3@3.3.1-r0?arch=x86_64":    {"apk", "alpine", "libssl3", "3.3.1-r0"},
		"pkg:golang/golang.org/x/net@v0.20.0#sub/path":   {"golang", "golang.org/x", "net", "v0.20.0"},
		"pkg:npm/%40angular/core@17.0.0":                 {"npm", "@angular", "core", "17.0.0"},
		"pkg:oci/app@sha256%3Aabc?repository_url=r.io/a": {"oci", "", "app", "sha256:abc"},
		"pkg:Maven/org.example/lib":                      {"maven", "org.example", "lib", ""},
	} {
		if got, ok := parsePurl(in); !ok || got != want {
			t.Errorf("parsePurl(%s) = %+v", in, got)
		}
	}
	for _, in := range []string{"apk/alpine/x", "pkg:", "pkg:apk", "pkg:apk/"} {
		if _, ok := parsePurl(in); ok {
			t.Errorf("parsePurl(%s) should fail", in)
		}
	}
	for _, c := range [][3]string{{"1:2.3-1", "2.3-1", "y"}, {"2.3", "2.4", ""}, {"", "1", "y"}, {"x:1", "1", ""}} {
		if versionsMatch(c[0], c[1]) != (c[2] == "y") {
			t.Errorf("versionsMatch(%s, %s)", c[0], c[1])
		}
	}
	f := &finding{id: "CVE-1", pkg: "busybox", installed: "1.36.1-r29"}
	for name, want := range map[string]bool{"busybox": true, "busybox 1.36.1-r29": true, "busybox 1.36.0": false, "BusyBox": true, "bash": false, "": false} {
		if nameMatches(name, "", f) != want {
			t.Errorf("nameMatches(%q)", name)
		}
	}
	if (vexProduct{purl: "pkg:"}).names(f) {
		t.Error("a broken purl names nothing")
	}
}

func TestApplyVEXProducts(t *testing.T) {
	report := parseOK(t, []byte(trivyReport))
	// A CycloneDX SBOM with an analysis per vulnerability is also VEX.
	cdx := parseOK(t, []byte(`{"bomFormat": "CycloneDX", "specVersion": "1.6",
	  "metadata": {"timestamp": "2026-11-01T00:00:00Z", "component": {"bom-ref": "app", "type": "container", "name": "app"}},
	  "components": [
	    {"bom-ref": "image-b", "type": "container", "name": "app", "purl": "pkg:oci/app@sha256%3Abbb"},
	    {"bom-ref": "zlib", "type": "library", "name": "zlib", "version": "1.3.1", "purl": "pkg:apk/alpine/zlib@1.3.1"},
	    {"bom-ref": "busybox", "type": "library", "name": "busybox", "version": "1.36.1-r29"},
	    {"bom-ref": "net", "type": "library", "name": "golang.org/x/net", "purl": "pkg:oci/net-image"}],
	  "vulnerabilities": [
	    {"id": "CVE-2024-0002", "analysis": {"state": "resolved"}, "affects": [{"ref": "zlib"}]},
	    {"id": "CVE-2026-0003", "analysis": {"state": "false_positive", "lastUpdated": "2026-11-02T00:00:00Z"}, "affects": [{"ref": "busybox"}]},
	    {"id": "CVE-2026-0001", "analysis": {"state": "in_triage"}, "affects": [{"ref": "app"}]},
	    {"id": "CVE-2024-6119", "analysis": {"state": "not_affected"}, "affects": [{"ref": "image-b"}]},
	    {"id": "CVE-2024-45288", "references": [{"id": "GHSA-abcd-efgh-ijkl"}], "analysis": {"state": "exploitable"}, "affects": [{"ref": "net"}]},
	    {"id": "CVE-2026-0004", "affects": [{"ref": "app", "versions": [{"version": "1", "status": "unknown"}]}]}]}`))
	if !cdx.HasStatements() {
		t.Fatal("no statements in the SBOM")
	}
	rows := vexColumn(t, ApplyVEX(report, []*Document{cdx}, "sha256:aaa"))
	for id, want := range map[string]string{
		"CVE-2024-0002":       "fixed",
		"CVE-2026-0003":       "not_affected",
		"CVE-2026-0001":       "under_investigation",
		"CVE-2024-6119":       "", // pinned to another image
		"GHSA-abcd-efgh-ijkl": "affected",
	} {
		if got := rows[id].VEX; got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}

	// Subcomponents of OpenVEX 0.0.1 without products.
	old := parseOK(t, []byte(`{"@context": "https://openvex.dev/ns", "statements": [
	  {"vulnerability": "CVE-2024-0002", "subcomponents": ["pkg:apk/alpine/zlib"], "status": "not_affected"},
	  {"vulnerability": "CVE-2026-0001", "subcomponents": ["pkg:apk/alpine/busybox"], "status": "not_affected"}]}`))
	rows = vexColumn(t, ApplyVEX(report, []*Document{old}))
	if rows["CVE-2024-0002"].VEX != "not_affected" || rows["CVE-2026-0001"].VEX != "" {
		t.Errorf("subcomponents: %q %q", rows["CVE-2024-0002"].VEX, rows["CVE-2026-0001"].VEX)
	}

	// All resolved.
	one := parseOK(t, []byte(`{"SchemaVersion": 2, "Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-2024-0002", "PkgName": "zlib", "Severity": "LOW"}]}]}`))
	if got := fieldValue(ApplyVEX(one, []*Document{old}), "Findings"); got != "none open, 1 resolved by VEX" {
		t.Errorf("all resolved: %q", got)
	}
}
