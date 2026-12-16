package content

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// pkg is a package of an SBOM.
type pkg struct {
	name, version, license, purl, typ string
}

// Package is a package an SBOM lists. Type is the package URL type, or
// what the SBOM says the package is (library, operating-system, …).
type Package struct {
	Name, Version, Type, License, PURL string
}

// sbomDocument renders packages as an SBOM document.
func sbomDocument(format string, fields []Field, pkgs []pkg) *Document {
	slices.SortStableFunc(pkgs, func(a, b pkg) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.name), strings.ToLower(b.name)), cmp.Compare(a.version, b.version))
	})
	doc := &Document{
		Type: "SBOM (" + format + ")",
		Table: Table{Item: "packages", Columns: []Column{{Title: "NAME"}, {Title: "VERSION", Max: 24},
			{Title: "TYPE", Max: 10}, {Title: "LICENSE", Max: 28}, {Title: "PURL"}}},
		Packages: make([]Package, 0, len(pkgs)),
	}
	for _, p := range pkgs {
		typ := p.typ
		if t := purlType(p.purl); t != "" {
			typ = t
		}
		doc.Rows = append(doc.Rows, Row{Cells: []string{p.name, p.version, typ, p.license, p.purl}, Copy: cmp.Or(p.purl, p.name)})
		doc.Packages = append(doc.Packages, Package{Name: p.name, Version: p.version, Type: typ, License: p.license, PURL: p.purl})
	}
	doc.Fields = append(fields,
		Field{Label: "Packages", Value: fmt.Sprint(len(pkgs))},
		Field{Label: "Licenses", Value: licenseSummary(pkgs)})
	return doc
}

// purlType returns the package type of a package URL: pkg:npm/... is npm.
func purlType(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	typ, _, _ := strings.Cut(rest, "/")
	return typ
}

// licenseSummary counts the most common licenses: "MIT 12, Apache-2.0 3,
// 2 more, 4 without".
func licenseSummary(pkgs []pkg) string {
	counts := map[string]int{}
	without := 0
	for _, p := range pkgs {
		if p.license == "" {
			without++
			continue
		}
		counts[p.license]++
	}
	names := slices.SortedFunc(maps.Keys(counts), func(a, b string) int {
		return cmp.Or(cmp.Compare(counts[b], counts[a]), cmp.Compare(a, b))
	})
	var parts []string
	for i, n := range names {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("%d more", len(names)-5))
			break
		}
		parts = append(parts, fmt.Sprintf("%s %d", n, counts[n]))
	}
	if without > 0 {
		parts = append(parts, fmt.Sprintf("%d without", without))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// spdxNone tells SPDX placeholders from licenses.
func spdxNone(s string) bool {
	return s == "" || s == "NOASSERTION" || s == "NONE"
}

func parseSPDX(data []byte) (*Document, error) {
	var d struct {
		SPDXVersion  string `json:"spdxVersion"`
		Name         string `json:"name"`
		CreationInfo struct {
			Created  string   `json:"created"`
			Creators []string `json:"creators"`
		} `json:"creationInfo"`
		Packages []struct {
			Name             string `json:"name"`
			VersionInfo      string `json:"versionInfo"`
			LicenseConcluded string `json:"licenseConcluded"`
			LicenseDeclared  string `json:"licenseDeclared"`
			PrimaryPurpose   string `json:"primaryPackagePurpose"`
			ExternalRefs     []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("SPDX: %w", err)
	}
	pkgs := make([]pkg, 0, len(d.Packages))
	for _, p := range d.Packages {
		license := p.LicenseConcluded
		if spdxNone(license) {
			license = p.LicenseDeclared
		}
		if spdxNone(license) {
			license = ""
		}
		q := pkg{name: p.Name, version: p.VersionInfo, license: license, typ: strings.ToLower(p.PrimaryPurpose)}
		for _, r := range p.ExternalRefs {
			if r.ReferenceType == "purl" {
				q.purl = r.ReferenceLocator
				break
			}
		}
		pkgs = append(pkgs, q)
	}
	version := strings.TrimPrefix(d.SPDXVersion, "SPDX-")
	fields := append(field("Name", d.Name), timeField("Created", d.CreationInfo.Created)...)
	fields = append(fields, field("Creators", strings.Join(d.CreationInfo.Creators, ", "))...)
	return sbomDocument("SPDX "+version, fields, pkgs), nil
}

type cdxComponent struct {
	BOMRef     string         `json:"bom-ref"`
	Type       string         `json:"type"`
	Group      string         `json:"group"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	Purl       string         `json:"purl"`
	Licenses   []cdxLicense   `json:"licenses"`
	Components []cdxComponent `json:"components"`
	// Tools of CycloneDX 1.4 and older.
	Vendor string `json:"vendor"`
}

// cdxLicense is a license or a license expression. Since CycloneDX 1.6
// either may be declared or concluded.
type cdxLicense struct {
	License struct {
		ID              string `json:"id"`
		Name            string `json:"name"`
		Acknowledgement string `json:"acknowledgement"`
	} `json:"license"`
	Expression      string `json:"expression"`
	Acknowledgement string `json:"acknowledgement"`
}

func (l cdxLicense) concluded() bool {
	return cmp.Or(l.Acknowledgement, l.License.Acknowledgement) == "concluded"
}

// license combines the licenses of a component. As for SPDX, concluded
// licenses win over declared ones.
func (c cdxComponent) license() string {
	concluded := slices.ContainsFunc(c.Licenses, cdxLicense.concluded)
	var ls []string
	for _, l := range c.Licenses {
		if concluded && !l.concluded() {
			continue
		}
		if s := cmp.Or(l.Expression, l.License.ID, l.License.Name); s != "" {
			ls = append(ls, s)
		}
	}
	if len(ls) > 1 {
		// AND binds tighter than OR.
		for i, s := range ls {
			if strings.Contains(s, " OR ") {
				ls[i] = "(" + s + ")"
			}
		}
	}
	return strings.Join(ls, " AND ")
}

func (c cdxComponent) fullName() string {
	if c.Group != "" {
		return c.Group + "/" + c.Name
	}
	return c.Name
}

func parseCycloneDX(data []byte) (*Document, error) {
	var d struct {
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Timestamp string          `json:"timestamp"`
			Tools     json.RawMessage `json:"tools"`
			Component *cdxComponent   `json:"component"`
		} `json:"metadata"`
		Components      []cdxComponent     `json:"components"`
		Vulnerabilities []cdxVulnerability `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("CycloneDX: %w", err)
	}
	bom := cdxBOM{version: d.SpecVersion, components: map[string]cdxComponent{}}
	var pkgs []pkg
	var walk func([]cdxComponent)
	walk = func(cs []cdxComponent) {
		for _, c := range cs {
			pkgs = append(pkgs, pkg{name: c.fullName(), version: c.Version, license: c.license(), purl: c.Purl, typ: c.Type})
			if c.BOMRef != "" {
				bom.components[c.BOMRef] = c
			}
			walk(c.Components)
		}
	}
	walk(d.Components)

	var fields []Field
	if c := d.Metadata.Component; c != nil {
		bom.subject, bom.subjectRef = strings.TrimSpace(c.fullName()+" "+c.Version), c.BOMRef
		if c.BOMRef != "" {
			bom.components[c.BOMRef] = *c
		}
		fields = append(fields, field("Name", bom.subject)...)
	}
	bom.timestamp = d.Metadata.Timestamp
	fields = append(fields, timeField("Created", d.Metadata.Timestamp)...)
	fields = append(fields, field("Tools", cdxTools(d.Metadata.Tools))...)

	vulns := cdxVulnerabilities(bom, d.Vulnerabilities)
	if vulns != nil && len(pkgs) == 0 {
		// A VEX document or vulnerability report on its own.
		vulns.Fields = append(fields, vulns.Fields...)
		return vulns, nil
	}
	doc := sbomDocument("CycloneDX "+d.SpecVersion, fields, pkgs)
	if vulns != nil {
		doc.Fields = append(doc.Fields, vulns.Fields...)
		doc.More = append(doc.More, vulns.Table)
		doc.statements = vulns.statements
	}
	return doc, nil
}

// cdxTools names the tools of a CycloneDX BOM: a list before 1.5, an
// object with components and services since.
func cdxTools(raw json.RawMessage) string {
	var tools []cdxComponent
	if err := json.Unmarshal(raw, &tools); err != nil {
		var obj struct {
			Components []cdxComponent `json:"components"`
			Services   []cdxComponent `json:"services"`
		}
		if json.Unmarshal(raw, &obj) != nil {
			return ""
		}
		tools = append(obj.Components, obj.Services...)
	}
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		names = append(names, strings.TrimSpace(t.Name+" "+t.Version))
	}
	return strings.Join(names, ", ")
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}
