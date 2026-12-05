package main

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"text/template"
	"time"

	"github.com/opencontainers/go-digest"

	"github.com/beagle-oci/beagle/internal/config"
)

// Demo documents for the content viewer: what syft, Trivy, GitHub Actions,
// vexctl and a vendor's CSAF tooling produce, trimmed to a handful of entries.

type demoPackage struct {
	name, version, license, purl string
}

var demoPackages = []demoPackage{
	{"alpine-baselayout", "3.6.5-r0", "GPL-2.0-only", "pkg:apk/alpine/alpine-baselayout@3.6.5-r0?arch=x86_64"},
	{"busybox", "1.36.1-r29", "GPL-2.0-only", "pkg:apk/alpine/busybox@1.36.1-r29?arch=x86_64"},
	{"ca-certificates-bundle", "20240705-r0", "MPL-2.0 AND MIT", "pkg:apk/alpine/ca-certificates-bundle@20240705-r0?arch=x86_64"},
	{"libcrypto3", "3.3.2-r0", "Apache-2.0", "pkg:apk/alpine/libcrypto3@3.3.2-r0?arch=x86_64"},
	{"libssl3", "3.3.1-r0", "Apache-2.0", "pkg:apk/alpine/libssl3@3.3.1-r0?arch=x86_64"},
	{"musl", "1.2.5-r0", "MIT", "pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64"},
	{"zlib", "1.3.1-r1", "Zlib", "pkg:apk/alpine/zlib@1.3.1-r1?arch=x86_64"},
	{"github.com/charmbracelet/bubbletea", "v1.3.10", "MIT", "pkg:golang/github.com/charmbracelet/bubbletea@v1.3.10"},
	{"golang.org/x/crypto", "v0.28.0", "BSD-3-Clause", "pkg:golang/golang.org/x/crypto@v0.28.0"},
	{"oras.land/oras-go/v2", "v2.7.0", "Apache-2.0", "pkg:golang/oras.land/oras-go/v2@v2.7.0"},
	{"stdlib", "go1.27.4", "BSD-3-Clause", "pkg:golang/stdlib@1.27.4"},
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func spdxDocument() string {
	var pkgs []map[string]any
	for _, p := range demoPackages {
		pkgs = append(pkgs, map[string]any{
			"name": p.name, "SPDXID": "SPDXRef-Package-" + p.name, "versionInfo": p.version,
			"downloadLocation": "NOASSERTION", "licenseConcluded": "NOASSERTION", "licenseDeclared": p.license,
			"externalRefs": []map[string]string{{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": p.purl}},
		})
	}
	return string(mustJSON(map[string]any{
		"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
		"name": "demo/app", "documentNamespace": "https://example.com/spdx/demo-app",
		"creationInfo": map[string]any{"created": time.Now().UTC().Format(time.RFC3339), "creators": []string{"Organization: beagle", "Tool: syft-1.14.0"}},
		"packages":     pkgs,
	}))
}

// cyclonedxDocument is what trivy image --format cyclonedx writes: the
// packages and, linked to them, the vulnerabilities found.
func cyclonedxDocument() json.RawMessage {
	var comps []map[string]any
	refs := map[string]string{}
	for _, p := range demoPackages {
		comps = append(comps, map[string]any{
			"bom-ref": p.purl, "type": "library", "name": p.name, "version": p.version, "purl": p.purl,
			"licenses": []map[string]any{{"expression": p.license}},
		})
		refs[p.name] = p.purl
	}
	var vulns []map[string]any
	for _, f := range demoFindings {
		vulns = append(vulns, map[string]any{
			"id":             f.id,
			"source":         map[string]string{"name": "nvd", "url": "https://nvd.nist.gov/vuln/detail/" + f.id},
			"ratings":        []map[string]any{{"source": map[string]string{"name": "nvd"}, "severity": strings.ToLower(f.severity)}},
			"description":    f.title,
			"recommendation": "Upgrade " + f.pkg + " to version " + f.fixed,
			"affects": []map[string]any{{"ref": refs[f.pkg],
				"versions": []map[string]string{{"version": f.installed, "status": "affected"}}}},
		})
	}
	return mustJSON(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools":     map[string]any{"components": []map[string]string{{"type": "application", "name": "trivy", "version": "0.58.1"}}},
			"component": map[string]string{"type": "container", "name": "demo/app", "version": "1.0.0"},
		},
		"components":      comps,
		"vulnerabilities": vulns,
	})
}

// cyclonedxVEX answers the findings of the scans for the arm64 image, as a
// CycloneDX VEX document.
func cyclonedxVEX() json.RawMessage {
	app := map[string]string{"ref": "demo-app"}
	return mustJSON(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"component": map[string]string{"bom-ref": "demo-app", "type": "container", "name": "demo/app", "version": "1.0.0"},
		},
		"vulnerabilities": []map[string]any{
			{"id": "CVE-2025-26519", "affects": []map[string]string{app},
				"analysis": map[string]any{"state": "exploitable", "response": []string{"update"},
					"detail": "Rebuild on musl 1.2.5-r9, planned for 1.0.1."}},
			{"id": "CVE-2024-45337", "affects": []map[string]string{app}, "analysis": map[string]any{"state": "in_triage"}},
			{"id": "CVE-2024-6119", "affects": []map[string]string{app},
				"analysis": map[string]any{"state": "not_affected", "justification": "code_not_reachable",
					"detail": "demo/app never checks X.509 names."}},
			{"id": "CVE-2024-9143", "affects": []map[string]string{app},
				"analysis": map[string]any{"state": "not_affected", "justification": "requires_configuration"}},
		},
	})
}

func provenancePredicate() json.RawMessage {
	return mustJSON(map[string]any{
		"buildDefinition": map[string]any{
			"buildType": "https://actions.github.io/buildtypes/workflow/v1",
			"externalParameters": map[string]any{"workflow": map[string]string{
				"repository": "https://github.com/beagle-oci/demo", "path": ".github/workflows/release.yml", "ref": "refs/tags/v1.0.0"}},
			"resolvedDependencies": []map[string]any{{
				"uri":    "git+https://github.com/beagle-oci/demo@refs/tags/v1.0.0",
				"digest": map[string]string{"gitCommit": demoCommit},
			}},
		},
		"runDetails": map[string]any{
			"builder":  map[string]string{"id": demoWorkflow},
			"metadata": map[string]string{"invocationId": "https://github.com/beagle-oci/demo/actions/runs/4242/attempts/1"},
		},
	})
}

// demoCommit is the source revision the demo provenance names.
const demoCommit = "4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39"

// statement wraps predicate in an in-toto v0.1 statement about subject, the
// way BuildKit and cosign < v3 wrote them.
func statement(name string, subject digest.Digest, predicateType string, predicate json.RawMessage) []byte {
	return mustJSON(map[string]any{
		"_type": "https://in-toto.io/Statement/v0.1", "predicateType": predicateType,
		"subject":   []map[string]any{{"name": name, "digest": map[string]string{subject.Algorithm().String(): subject.Encoded()}}},
		"predicate": predicate,
	})
}

// buildkitProvenance is the SLSA v0.2 provenance docker buildx attaches.
func buildkitProvenance(version string) json.RawMessage {
	source := "https://github.com/beagle-oci/demo.git#refs/tags/" + version
	finished := time.Now().UTC()
	return mustJSON(map[string]any{
		"builder":   map[string]string{"id": "https://github.com/beagle-oci/demo/actions/runs/4300"},
		"buildType": "https://mobyproject.org/buildkit@v1",
		"invocation": map[string]any{
			"configSource": map[string]any{"uri": source, "digest": map[string]string{"sha1": demoCommit}, "entryPoint": "Dockerfile"},
			"environment":  map[string]string{"platform": "linux/amd64"},
		},
		"metadata": map[string]string{
			"buildInvocationId": "q8wz3n1kd7v2m5xj0c4r9t6yb",
			"buildStartedOn":    finished.Add(-2 * time.Minute).Format(time.RFC3339),
			"buildFinishedOn":   finished.Format(time.RFC3339),
		},
		"materials": []map[string]any{
			{"uri": "pkg:docker/alpine@3.20?platform=linux%2Famd64", "digest": map[string]string{"sha256": digest.FromString("alpine:3.20").Encoded()}},
			{"uri": source, "digest": map[string]string{"sha1": demoCommit}},
		},
	})
}

// legacyAttestation is what cosign < v3 pushed under the .att tag: a DSSE
// envelope around an in-toto statement. The demo leaves it unsigned.
func legacyAttestation(name string, subject digest.Digest) string {
	payload := statement(name, subject, "https://slsa.dev/provenance/v0.2", buildkitProvenance("v1.0.0"))
	return string(mustJSON(map[string]any{
		"payloadType": "application/vnd.in-toto+json",
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []any{},
	}))
}

// demoFindings are the vulnerabilities of the demo scans.
var demoFindings = []struct {
	id, severity, pkg, installed, fixed, title string
	score                                      string
}{
	{"CVE-2024-6119", "HIGH", "libssl3", "3.3.1-r0", "3.3.2-r0", "openssl: Possible denial of service in X.509 name checks", "7.5"},
	{"CVE-2024-9143", "LOW", "libcrypto3", "3.3.2-r0", "3.3.2-r1", "openssl: Low-level invalid GF(2^m) parameters lead to OOB memory access", "4.3"},
	{"CVE-2025-26519", "CRITICAL", "musl", "1.2.5-r0", "1.2.5-r9", "musl: iconv out-of-bounds write", "9.8"},
	{"CVE-2024-45337", "MEDIUM", "golang.org/x/crypto", "v0.28.0", "v0.31.0", "golang.org/x/crypto/ssh: misuse of ServerConfig.PublicKeyCallback", "5.3"},
}

func sarifReport() string {
	var rules, results []map[string]any
	for i, f := range demoFindings {
		rules = append(rules, map[string]any{
			"id": f.id, "shortDescription": map[string]string{"text": f.title},
			"properties": map[string]any{"security-severity": f.score, "tags": []string{"vulnerability", "security", f.severity}},
		})
		results = append(results, map[string]any{
			"ruleId": f.id, "ruleIndex": i, "level": "error",
			"message": map[string]string{"text": "Package: " + f.pkg + "\nInstalled Version: " + f.installed +
				"\nVulnerability " + f.id + "\nSeverity: " + f.severity + "\nFixed Version: " + f.fixed},
		})
	}
	return string(mustJSON(map[string]any{
		"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []map[string]any{{
			"tool":    map[string]any{"driver": map[string]any{"name": "Trivy", "version": "0.56.1", "rules": rules}},
			"results": results,
		}},
	}))
}

func vulnPredicate() json.RawMessage {
	var vulns []map[string]string
	for _, f := range demoFindings {
		vulns = append(vulns, map[string]string{"VulnerabilityID": f.id, "PkgName": f.pkg, "InstalledVersion": f.installed,
			"FixedVersion": f.fixed, "Severity": f.severity, "Title": f.title})
	}
	now := time.Now().UTC().Format(time.RFC3339)
	return mustJSON(map[string]any{
		"invocation": map[string]string{"uri": "https://github.com/beagle-oci/demo/actions/runs/4243"},
		"scanner": map[string]any{
			"uri": "pkg:github/aquasecurity/trivy@0.56.1", "version": "0.56.1",
			"result": map[string]any{"SchemaVersion": 2, "ArtifactName": "demo/app:v0.9.0", "CreatedAt": now,
				"Results": []map[string]any{{"Target": "demo/app (alpine 3.20.3)", "Vulnerabilities": vulns}}},
		},
		"metadata": map[string]string{"scanStartedOn": now, "scanFinishedOn": now},
	})
}

func openvexDocument() string {
	return string(mustJSON(map[string]any{
		"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.com/vex/demo-app-1.0.0",
		"author": "beagle demo <security@beagle.example>", "timestamp": time.Now().UTC().Format(time.RFC3339), "version": 1,
		"statements": []map[string]any{
			{"vulnerability": map[string]string{"name": "CVE-2024-6119"}, "products": []map[string]string{{"@id": "pkg:oci/app"}},
				"status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"},
			{"vulnerability": map[string]string{"name": "CVE-2025-26519"}, "products": []map[string]string{{"@id": "pkg:oci/app"}},
				"status": "affected", "action_statement": "Rebuild on musl 1.2.5-r9"},
			{"vulnerability": map[string]string{"name": "CVE-2024-45337"}, "products": []map[string]string{{"@id": "pkg:oci/app"}},
				"status": "under_investigation"},
		},
	}))
}

// csafVEX is a CSAF 2.0 VEX document about demo/app 0.9.0 and 1.0.0, answering
// the findings of the demo scans.
func csafVEX(name string, release digest.Digest) string {
	now := time.Now().UTC().Format(time.RFC3339)
	product := func(version, id string, helper map[string]string) map[string]any {
		p := map[string]any{"category": "product_version", "name": version,
			"product": map[string]any{"name": "demo/app " + version, "product_id": id}}
		if helper != nil {
			p["product"].(map[string]any)["product_identification_helper"] = helper
		}
		return p
	}
	purl := "pkg:oci/app@" + release.Algorithm().String() + "%3A" + release.Encoded() + "?repository_url=" + name
	return string(mustJSON(map[string]any{
		"document": map[string]any{
			"category": "csaf_vex", "csaf_version": "2.0", "lang": "en",
			"publisher": map[string]string{"category": "vendor", "name": "beagle demo PSIRT", "namespace": "https://beagle.example"},
			"title":     "VEX for demo/app 0.9.0 and 1.0.0",
			"tracking": map[string]any{
				"id": "BEAGLE-VEX-2026-0001", "version": "2", "status": "final",
				"initial_release_date": now, "current_release_date": now,
				"revision_history": []map[string]string{
					{"date": now, "number": "1", "summary": "Initial version."},
					{"date": now, "number": "2", "summary": "Added CVE-2024-9143."},
				},
			},
		},
		"product_tree": map[string]any{
			"branches": []map[string]any{{
				"category": "vendor", "name": "beagle demo",
				"branches": []map[string]any{{
					"category": "product_name", "name": "demo/app",
					"branches": []map[string]any{
						product("0.9.0", "app-0.9.0", map[string]string{"purl": purl}),
						product("1.0.0", "app-1.0.0", nil),
					},
				}},
			}},
		},
		"vulnerabilities": []map[string]any{
			{"cve": "CVE-2025-26519", "title": "musl: iconv out-of-bounds write",
				"product_status": map[string][]string{"known_affected": {"app-0.9.0", "app-1.0.0"}},
				"remediations": []map[string]any{{"category": "vendor_fix", "details": "Rebuild on musl 1.2.5-r9, planned for 1.0.1.",
					"product_ids": []string{"app-0.9.0", "app-1.0.0"}}}},
			{"cve": "CVE-2024-45337", "title": "golang.org/x/crypto/ssh: Misuse of ServerConfig.PublicKeyCallback",
				"product_status": map[string][]string{"under_investigation": {"app-0.9.0"}}},
			{"cve": "CVE-2024-6119", "title": "openssl: Possible denial of service in X.509 name checks",
				"product_status": map[string][]string{"known_not_affected": {"app-0.9.0"}},
				"flags":          []map[string]any{{"label": "vulnerable_code_not_in_execute_path", "product_ids": []string{"app-0.9.0"}}}},
			{"cve": "CVE-2024-9143", "title": "openssl: Low-level invalid GF(2^m) parameters lead to OOB memory access",
				"product_status": map[string][]string{"known_not_affected": {"app-0.9.0"}},
				"threats": []map[string]any{{"category": "impact",
					"details": "demo/app never passes explicit GF(2^m) curve parameters to openssl.", "product_ids": []string{"app-0.9.0"}}}},
		},
	}))
}

// demoConfig is a beagle config with contexts for the demo registry.
const demoConfig = `# Written by make seed: contexts for the demo registry. In beagle, :ctx
# lists them and :ctx <name> switches.
current-context: demo
contexts:
  # Trusts what release@beagle.example signed: demo/docs:latest, signed by
  # someone else, shows up as untrusted. The Notation trust policy trusts
  # the demo CA for {{.Prefix}}/app.
  - name: demo
    registry: {{.Host}}/{{.Prefix}}/app{{.PlainHTTP}}
    sigstore-root: {{.Root}}
    keys: [{{.Key}}]
    certificate-identity: release@beagle.example
    certificate-oidc-issuer: https://accounts.beagle.example
    notation-config: {{.Notation}}
  # The same, but the docs team signs its own repository.
  - name: demo-docs-team
    registry: {{.Host}}/{{.Prefix}}/docs{{.PlainHTTP}}
    sigstore-root: {{.Root}}
    keys: [{{.Key}}]
    certificate-identity: release@beagle.example
    certificate-oidc-issuer: https://accounts.beagle.example
    notation-config: {{.Notation}}
    policies:
      - repositories: [{{.Prefix}}/docs]
        certificate-identity: intern@beagle.example
        certificate-oidc-issuer: https://accounts.beagle.example
  - name: demo-unverified
    registry: {{.Host}}/{{.Prefix}}/app{{.PlainHTTP}}
    no-verify: true
aliases:
  app: open {{.Prefix}}/app:v1.0.0
  rc: open {{.Prefix}}/app:v1.1.0-rc.1
`

// writeDemoConfig writes demoConfig with paths relative to the config file
// and checks that beagle reads it.
func writeDemoConfig(path string, s *seeder, trustedRoot, publicKey, notationDir string) error {
	rel := func(p string) (string, error) {
		dir, err := filepath.Abs(filepath.Dir(path))
		if err != nil {
			return "", err
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		return filepath.Rel(dir, abs)
	}
	root, err := rel(trustedRoot)
	if err != nil {
		return err
	}
	key, err := rel(publicKey)
	if err != nil {
		return err
	}
	notation, err := rel(notationDir)
	if err != nil {
		return err
	}
	plain := ""
	if s.plainHTTP {
		plain = "\n    plain-http: true"
	}
	var b strings.Builder
	err = template.Must(template.New("config").Parse(demoConfig)).Execute(&b, map[string]string{
		"Host": s.host, "Prefix": s.prefix, "Root": root, "Key": key, "Notation": notation, "PlainHTTP": plain,
	})
	if err != nil {
		return err
	}
	if err := writeFile(path, []byte(b.String())); err != nil {
		return err
	}
	_, err = config.Load(path, true)
	return err
}
