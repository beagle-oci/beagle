package content

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Applying VEX: the parsers of every VEX format (OpenVEX, CycloneDX, CSAF)
// also normalize their statements to vexStatement, and the rows of findings
// carry the finding with its package. ApplyVEX marks each finding with the
// latest statement that covers it.

// vexStatement is a VEX statement: the status of a vulnerability in products.
type vexStatement struct {
	// vulns are the vulnerability's ID and aliases.
	vulns []string
	// products the statement is about; none means the artifact the VEX
	// document is attached to.
	products []vexProduct
	// status is one of the VEX statuses OpenVEX uses: not_affected,
	// affected, fixed, under_investigation.
	status string
	// why is the justification, impact or action statement.
	why  string
	time time.Time
}

// vexProduct is what a statement is about: the artifact (an image) that
// holds the packages, optionally narrowed to some of them, or a package.
type vexProduct struct {
	// artifact is set for the scanned artifact itself rather than one of
	// its packages: every finding belongs to it.
	artifact bool
	// digest pins an artifact to a manifest digest (pkg:oci/app@sha256:…).
	digest string
	// purl identifies a package; name and version name it without one.
	purl, name, version string
	// subcomponents narrow an artifact to the packages they name.
	subcomponents []vexProduct
}

// vexStatuses are the statuses a VEX statement can have.
var vexStatuses = []string{"not_affected", "affected", "fixed", "under_investigation"}

// productOf reads a product identifier that may name the artifact or a
// package: purls of images (oci, docker) and anything that is no purl (an
// IRI, a product name) name the artifact, other purls a package.
func productOf(id string) vexProduct {
	p, ok := parsePurl(id)
	switch {
	case !ok:
		return vexProduct{artifact: true, name: id}
	case p.typ != "oci" && p.typ != "docker":
		return vexProduct{purl: id}
	}
	a := vexProduct{artifact: true, name: id}
	if strings.HasPrefix(p.version, "sha256:") || strings.HasPrefix(p.version, "sha512:") {
		a.digest = p.version
	}
	return a
}

// packageOf reads the identifier of a subcomponent: a purl or a name.
func packageOf(id string) vexProduct {
	if _, ok := parsePurl(id); ok {
		return vexProduct{purl: id}
	}
	return vexProduct{name: id}
}

// covers reports whether the statement is about the finding in the
// artifact with one of the subject digests (any, if none are known).
func (s *vexStatement) covers(f *finding, subjects []string) bool {
	if !slices.ContainsFunc(s.vulns, f.namedBy) {
		return false
	}
	if len(s.products) == 0 {
		return true
	}
	return slices.ContainsFunc(s.products, func(p vexProduct) bool { return p.covers(f, subjects) })
}

func (p vexProduct) covers(f *finding, subjects []string) bool {
	if !p.artifact {
		return p.names(f)
	}
	if p.digest != "" && len(subjects) > 0 && !slices.Contains(subjects, p.digest) {
		// A statement about another image or platform.
		return false
	}
	if len(p.subcomponents) == 0 {
		return true
	}
	return slices.ContainsFunc(p.subcomponents, func(s vexProduct) bool { return s.names(f) })
}

// names reports whether the package p is the package of the finding: the
// same purl (type, namespace and name), or the same name if the finding has
// no purl; versions must agree where both are known.
func (p vexProduct) names(f *finding) bool {
	if p.purl == "" {
		return nameMatches(p.name, p.version, f)
	}
	pp, ok := parsePurl(p.purl)
	if !ok {
		return false
	}
	if fp, ok := parsePurl(f.purl); ok {
		return strings.EqualFold(pp.typ, fp.typ) && strings.EqualFold(pp.namespace, fp.namespace) &&
			strings.EqualFold(pp.name, fp.name) && versionsMatch(pp.version, fp.version)
	}
	for _, name := range []string{pp.name, pp.namespace + "/" + pp.name, pp.namespace + ":" + pp.name} {
		if strings.EqualFold(name, f.pkg) {
			return versionsMatch(pp.version, f.installed)
		}
	}
	return false
}

// nameMatches compares a package named without a purl, like "busybox" or
// "busybox 1.36.1-r2", with the package of a finding.
func nameMatches(name, version string, f *finding) bool {
	if f.pkg == "" || name == "" {
		return false
	}
	if strings.EqualFold(name, f.pkg) {
		return versionsMatch(version, f.installed)
	}
	if version == "" && len(name) > len(f.pkg) && strings.EqualFold(name[:len(f.pkg)+1], f.pkg+" ") {
		return versionsMatch(name[len(f.pkg)+1:], f.installed)
	}
	return false
}

// versionsMatch compares versions where both are known, ignoring a Debian
// style epoch ("1:") that only one of them may carry.
func versionsMatch(a, b string) bool {
	if a == "" || b == "" || a == b {
		return true
	}
	strip := func(v string) string {
		if i := strings.Index(v, ":"); i > 0 && strings.Trim(v[:i], "0123456789") == "" {
			return v[i+1:]
		}
		return v
	}
	return strip(a) == strip(b)
}

// namedBy reports whether a vulnerability ID or alias names the finding.
// Grype's SARIF output appends the package to the ID (CVE-2024-1-expat).
func (f *finding) namedBy(vuln string) bool {
	return vuln != "" && (strings.EqualFold(vuln, f.id) || (f.pkg != "" && strings.EqualFold(vuln+"-"+f.pkg, f.id)))
}

// purl is the part of a package URL that identifies a package.
type purl struct {
	typ, namespace, name, version string
}

// parsePurl reads pkg:type/namespace/name@version?qualifiers#subpath.
func parsePurl(s string) (purl, bool) {
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return purl{}, false
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	typ, rest, ok := strings.Cut(strings.TrimLeft(rest, "/"), "/")
	if !ok || typ == "" {
		return purl{}, false
	}
	var p purl
	p.typ = strings.ToLower(typ)
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest, p.version = rest[:i], unescape(rest[i+1:])
	}
	segs := strings.Split(strings.Trim(rest, "/"), "/")
	for i, s := range segs {
		segs[i] = unescape(s)
	}
	p.name, p.namespace = segs[len(segs)-1], strings.Join(segs[:len(segs)-1], "/")
	return p, p.name != ""
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// Resolved reports whether a VEX statement says the finding's package is
// not affected or the vulnerability is fixed.
func (r Row) Resolved() bool {
	return r.VEX == "not_affected" || r.VEX == "fixed"
}

// HasFindings reports whether the document lists vulnerability findings,
// which ApplyVEX can mark.
func (d *Document) HasFindings() bool {
	for _, t := range d.Tables() {
		if slices.ContainsFunc(t.Rows, func(r Row) bool { return r.finding != nil }) {
			return true
		}
	}
	return false
}

// HasStatements reports whether the document holds VEX statements.
func (d *Document) HasStatements() bool {
	return len(d.statements) > 0
}

// ApplyVEX returns a copy of report whose findings tables have a VEX column:
// the status of the latest statement in vex that covers each finding (by
// vulnerability ID or alias and package), with its justification or action.
// subjects are the digests of the scanned artifact (and of the index it is
// part of): statements about an image pinned to another digest do not
// apply. Findings that are not affected or fixed are Resolved. The Findings
// field then counts the open findings, and a VEX field sums up the
// statuses; if no statement covers a finding, that field is all that
// changes. Without findings or statements, report comes back as it is.
func ApplyVEX(report *Document, vex []*Document, subjects ...string) *Document {
	var sts []*vexStatement
	for _, d := range vex {
		for i := range d.statements {
			sts = append(sts, &d.statements[i])
		}
	}
	if len(sts) == 0 || !report.HasFindings() {
		return report
	}
	out := *report
	statuses := map[string]int{}
	open := map[string]int{}
	resolved := 0
	apply := func(t Table) Table {
		if !slices.ContainsFunc(t.Rows, func(r Row) bool { return r.finding != nil }) {
			return t
		}
		col := len(t.Columns)
		if i := slices.IndexFunc(t.Columns, func(c Column) bool { return c.Title == "TITLE" }); i >= 0 {
			col = i
		}
		t.Columns = slices.Insert(slices.Clone(t.Columns), col, Column{Title: "VEX", Max: 52})
		rows := make([]Row, len(t.Rows))
		for i, r := range t.Rows {
			r.Cells = slices.Insert(slices.Clone(r.Cells), col, "")
			if r.finding != nil {
				if s := latestStatement(sts, r.finding, subjects); s != nil {
					r.VEX = s.status
					r.Cells[col] = s.status
					if s.why != "" {
						r.Cells[col] += ": " + s.why
					}
					statuses[s.status]++
				}
				if r.Resolved() {
					resolved++
				} else {
					open[r.Severity]++
				}
			}
			rows[i] = r
		}
		t.Rows = rows
		return t
	}
	out.Table = apply(report.Table)
	out.More = make([]Table, len(report.More))
	for i, t := range report.More {
		out.More[i] = apply(t)
	}
	if len(statuses) == 0 {
		// An empty column says nothing the VEX field does not.
		out.Table, out.More = report.Table, report.More
	}

	out.Fields = slices.Clone(report.Fields)
	if resolved > 0 {
		summary := severitySummary(open) + " open"
		if len(open) == 0 {
			summary = "none open"
		}
		summary += fmt.Sprintf(", %d resolved by VEX", resolved)
		for i, f := range out.Fields {
			if f.Label == "Findings" {
				out.Fields[i].Value = summary
			}
		}
	}
	docs := "1 VEX document"
	if len(vex) != 1 {
		docs = fmt.Sprintf("%d VEX documents", len(vex))
	}
	summary := "no statement covers these findings (" + docs + ")"
	if len(statuses) > 0 {
		summary = statusSummary(statuses) + " (" + docs + ")"
	}
	out.Fields = append(out.Fields, Field{Label: "VEX", Value: summary})
	return &out
}

// latestStatement returns the newest statement that covers the finding; of
// statements without a time or with the same one, the last.
func latestStatement(sts []*vexStatement, f *finding, subjects []string) *vexStatement {
	var best *vexStatement
	for _, s := range sts {
		if s.covers(f, subjects) && (best == nil || !s.time.Before(best.time)) {
			best = s
		}
	}
	return best
}
