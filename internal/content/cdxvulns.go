package content

import (
	"cmp"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// CycloneDX lists vulnerabilities next to (or instead of) components since
// 1.4. Scanners such as Trivy write them without an analysis: a
// vulnerability report. With an analysis they are VEX statements.

type cdxVulnerability struct {
	ID      string `json:"id"`
	Ratings []struct {
		Severity string `json:"severity"`
	} `json:"ratings"`
	// References are other IDs of the vulnerability, like a GHSA.
	References []struct {
		ID string `json:"id"`
	} `json:"references"`
	Description    string `json:"description"`
	Recommendation string `json:"recommendation"`
	Analysis       *struct {
		State         string   `json:"state"`
		Justification string   `json:"justification"`
		Response      []string `json:"response"`
		Detail        string   `json:"detail"`
		LastUpdated   string   `json:"lastUpdated"`
	} `json:"analysis"`
	Affects []cdxAffects `json:"affects"`
}

type cdxAffects struct {
	Ref      string `json:"ref"`
	Versions []struct {
		Version string `json:"version"`
		Status  string `json:"status"`
	} `json:"versions"`
}

// cdxStates maps CycloneDX analysis states onto the VEX statuses OpenVEX
// uses, so a filter finds them in every VEX format.
var cdxStates = map[string]string{
	"not_affected":           "not_affected",
	"false_positive":         "not_affected",
	"exploitable":            "affected",
	"in_triage":              "under_investigation",
	"resolved":               "fixed",
	"resolved_with_pedigree": "fixed",
}

// cdxBOM resolves the references of vulnerabilities in a BOM.
type cdxBOM struct {
	version string
	// components by bom-ref
	components map[string]cdxComponent
	// subject names the BOM's own component, for vulnerabilities that do
	// not say what they affect; subjectRef is its bom-ref.
	subject, subjectRef string
	// timestamp is when the BOM was made.
	timestamp string
}

// component resolves ref: a bom-ref of this BOM or a BOM-Link
// (urn:cdx:serial/version#bom-ref) into another one.
func (b cdxBOM) component(ref string) (cdxComponent, string, bool) {
	name := ref
	if strings.HasPrefix(ref, "urn:cdx:") {
		if _, frag, ok := strings.Cut(ref, "#"); ok {
			name = frag
			if s, err := url.PathUnescape(frag); err == nil {
				name = s
			}
		}
	}
	c, ok := b.components[name]
	return c, name, ok
}

// product names what ref points to: a component's purl or name and version.
func (b cdxBOM) product(ref string) string {
	c, name, ok := b.component(ref)
	if !ok {
		return name
	}
	return cmp.Or(c.Purl, strings.TrimSpace(c.fullName()+" "+c.Version))
}

// vexProduct reads what a reference in affects points to: the BOM's own
// component or another container is the artifact, other components and
// references into other BOMs are packages.
func (b cdxBOM) vexProduct(ref string) vexProduct {
	c, name, ok := b.component(ref)
	switch {
	case !ok:
		return packageOf(name)
	case name == b.subjectRef:
		return vexProduct{artifact: true, name: c.fullName()}
	case c.Purl != "":
		p := productOf(c.Purl)
		p.artifact = p.artifact || c.Type == "container"
		return p
	case c.Type == "container":
		return vexProduct{artifact: true, name: c.fullName()}
	}
	return vexProduct{name: c.fullName(), version: c.Version}
}

// cdxVulnerabilities turns the vulnerabilities of a BOM into VEX statements
// if any of them has an analysis, or into findings otherwise. It returns nil
// for a BOM without vulnerabilities.
func cdxVulnerabilities(bom cdxBOM, vulns []cdxVulnerability) *Document {
	if len(vulns) == 0 {
		return nil
	}
	for _, v := range vulns {
		if v.Analysis != nil && v.Analysis.State != "" {
			return cdxStatements(bom, vulns)
		}
	}
	return cdxFindings(bom, vulns)
}

func cdxStatements(bom cdxBOM, vulns []cdxVulnerability) *Document {
	doc := &Document{Type: "VEX (CycloneDX " + bom.version + ")", Table: vexTable()}
	counts := map[string]int{}
	for _, v := range vulns {
		var status, why string
		if a := v.Analysis; a != nil && a.State != "" {
			status = cmp.Or(cdxStates[a.State], a.State)
			if status == "not_affected" {
				// A false positive needs no justification; say so instead.
				fp := ""
				if a.State == "false_positive" {
					fp = a.State
				}
				why = cmp.Or(a.Justification, fp, oneLine(a.Detail))
			} else {
				why = strings.Join(a.Response, ", ")
				if d := oneLine(a.Detail); d != "" && why != "" {
					why += ": " + d
				} else if d != "" {
					why = d
				}
			}
		} else {
			status = cdxAffectsStatus(v.Affects)
		}
		if why == "" && status != "not_affected" {
			why = oneLine(v.Recommendation)
		}
		var products []string
		st := vexStatement{status: status, why: why, vulns: []string{v.ID}}
		for _, r := range v.References {
			st.vulns = append(st.vulns, r.ID)
		}
		for _, a := range v.Affects {
			products = append(products, bom.product(a.Ref))
			st.products = append(st.products, bom.vexProduct(a.Ref))
		}
		if len(products) == 0 && bom.subject != "" {
			products = []string{bom.subject}
		}
		if v.Analysis != nil {
			st.time = parseTime(cmp.Or(v.Analysis.LastUpdated, bom.timestamp))
		} else {
			st.time = parseTime(bom.timestamp)
		}
		if slices.Contains(vexStatuses, status) {
			doc.statements = append(doc.statements, st)
		}
		counts[status]++
		doc.Rows = append(doc.Rows, Row{
			Cells:    []string{v.ID, status, why, productList(products)},
			Severity: vexSeverity(status),
			Copy:     v.ID,
		})
	}
	doc.Fields = []Field{{Label: "Statements", Value: statusSummary(counts)}}
	return doc
}

// cdxAffectsStatus reads the status of a vulnerability without analysis from
// the versions it affects.
func cdxAffectsStatus(affects []cdxAffects) string {
	for _, a := range affects {
		for _, v := range a.Versions {
			switch v.Status {
			case "affected":
				return "affected"
			case "unaffected":
				return "not_affected"
			}
		}
	}
	return "unknown"
}

// trivyFix finds the fixed versions in Trivy's recommendations:
// "Upgrade <package> to version <version>", several joined by "; ".
var trivyFix = regexp.MustCompile(`Upgrade (\S+) to version ([^;]+)`)

func cdxFindings(bom cdxBOM, vulns []cdxVulnerability) *Document {
	var fs []finding
	for _, v := range vulns {
		severity := "unknown"
		for _, r := range v.Ratings {
			if s := normalizeSeverity(r.Severity); s != "unknown" {
				severity = s
				break
			}
		}
		fixes := trivyFix.FindAllStringSubmatch(v.Recommendation, -1)
		affects := v.Affects
		if len(affects) == 0 {
			affects = []cdxAffects{{}}
		}
		for _, a := range affects {
			f := finding{id: v.ID, severity: severity, title: oneLine(v.Description)}
			c, name, ok := bom.component(a.Ref)
			f.pkg = name
			if ok {
				f.pkg, f.installed, f.purl = c.fullName(), c.Version, c.Purl
			} else if _, isPurl := parsePurl(name); isPurl {
				f.purl = name
			}
			if len(a.Versions) > 0 {
				f.installed = cmp.Or(a.Versions[0].Version, f.installed)
			}
			for _, m := range fixes {
				// Trivy names Maven packages group:name, others by name.
				if len(fixes) == 1 || m[1] == c.Name || strings.HasSuffix(m[1], ":"+c.Name) {
					f.fixed = strings.TrimSpace(m[2])
					break
				}
			}
			fs = append(fs, f)
		}
	}
	return findingsDocument("CycloneDX "+bom.version, nil, fs)
}
