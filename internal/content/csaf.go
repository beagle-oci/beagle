package content

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// CSAF 2.0 (OASIS, ISO/IEC 20153): VEX documents (csaf_vex) and security
// advisories share one model. Products live in a tree and are referenced by
// ID; every vulnerability lists product IDs per status, and flags, threats
// and remediations say why or what to do, again per product or group.

type csafDocument struct {
	Document struct {
		Category    string `json:"category"`
		CSAFVersion string `json:"csaf_version"`
		Title       string `json:"title"`
		Publisher   struct {
			Name string `json:"name"`
		} `json:"publisher"`
		Tracking struct {
			ID                 string `json:"id"`
			Version            string `json:"version"`
			Status             string `json:"status"`
			CurrentReleaseDate string `json:"current_release_date"`
		} `json:"tracking"`
		AggregateSeverity struct {
			Text string `json:"text"`
		} `json:"aggregate_severity"`
	} `json:"document"`
	ProductTree struct {
		Branches         []csafBranch  `json:"branches"`
		FullProductNames []csafProduct `json:"full_product_names"`
		Relationships    []struct {
			Category                  string      `json:"category"`
			ProductReference          string      `json:"product_reference"`
			RelatesToProductReference string      `json:"relates_to_product_reference"`
			FullProductName           csafProduct `json:"full_product_name"`
		} `json:"relationships"`
		ProductGroups []struct {
			GroupID    string   `json:"group_id"`
			ProductIDs []string `json:"product_ids"`
		} `json:"product_groups"`
	} `json:"product_tree"`
	Vulnerabilities []csafVulnerability `json:"vulnerabilities"`
}

type csafBranch struct {
	Branches []csafBranch `json:"branches"`
	Product  *csafProduct `json:"product"`
}

type csafProduct struct {
	Name                        string `json:"name"`
	ProductID                   string `json:"product_id"`
	ProductIdentificationHelper struct {
		Purl string `json:"purl"`
	} `json:"product_identification_helper"`
}

// csafProducts names the products and groups a flag, threat or remediation
// applies to.
type csafProducts struct {
	ProductIDs []string `json:"product_ids"`
	GroupIDs   []string `json:"group_ids"`
}

type csafVulnerability struct {
	CVE string `json:"cve"`
	IDs []struct {
		Text string `json:"text"`
	} `json:"ids"`
	Title         string              `json:"title"`
	ProductStatus map[string][]string `json:"product_status"`
	Flags         []struct {
		csafProducts
		Label string `json:"label"`
	} `json:"flags"`
	Threats []struct {
		csafProducts
		Category string `json:"category"`
		Details  string `json:"details"`
	} `json:"threats"`
	Remediations []struct {
		csafProducts
		Category string `json:"category"`
		Details  string `json:"details"`
		URL      string `json:"url"`
	} `json:"remediations"`
}

// csafStatuses maps the product status categories onto the VEX statuses
// OpenVEX uses, so a filter finds both.
var csafStatuses = []struct {
	status     string
	categories []string
}{
	{"affected", []string{"known_affected", "first_affected", "last_affected"}},
	{"under_investigation", []string{"under_investigation"}},
	{"fixed", []string{"fixed", "first_fixed"}},
	{"not_affected", []string{"known_not_affected"}},
	{"recommended", []string{"recommended"}},
}

// csafVersion returns the CSAF version of a top-level document property,
// or "" if it is no CSAF 2.x document.
func csafVersion(raw json.RawMessage) string {
	var d struct {
		CSAFVersion string `json:"csaf_version"`
	}
	if json.Unmarshal(raw, &d) != nil || !strings.HasPrefix(d.CSAFVersion, "2.") {
		return ""
	}
	return d.CSAFVersion
}

func parseCSAF(data []byte) (*Document, error) {
	var d csafDocument
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("CSAF: %w", err)
	}
	version := "CSAF " + d.Document.CSAFVersion
	typ := version + " " + d.Document.Category
	switch d.Document.Category {
	case "csaf_vex":
		typ = "VEX (" + version + ")"
	case "csaf_security_advisory":
		typ = "Security advisory (" + version + ")"
	}
	doc := &Document{
		Type:  typ,
		Table: vexTable(),
	}

	names := d.productNames()
	vexProducts := d.vexProducts()
	groups := map[string][]string{}
	for _, g := range d.ProductTree.ProductGroups {
		groups[g.GroupID] = g.ProductIDs
	}
	covers := func(p csafProducts, id string) bool {
		if slices.Contains(p.ProductIDs, id) {
			return true
		}
		for _, g := range p.GroupIDs {
			if slices.Contains(groups[g], id) {
				return true
			}
		}
		return false
	}

	counts := map[string]int{}
	released := parseTime(d.Document.Tracking.CurrentReleaseDate)
	for _, v := range d.Vulnerabilities {
		id := v.CVE
		if id == "" && len(v.IDs) > 0 {
			id = v.IDs[0].Text
		}
		id = cmp.Or(id, oneLine(v.Title))
		vulns := []string{v.CVE}
		for _, i := range v.IDs {
			vulns = append(vulns, i.Text)
		}
		// why says, per product, why it is not affected or what to do.
		why := func(status, product string) string {
			switch status {
			case "not_affected":
				for _, f := range v.Flags {
					if covers(f.csafProducts, product) {
						return f.Label
					}
				}
				for _, t := range v.Threats {
					if t.Category == "impact" && covers(t.csafProducts, product) {
						return oneLine(t.Details)
					}
				}
			case "affected", "fixed":
				for _, r := range v.Remediations {
					if covers(r.csafProducts, product) {
						return r.Category + ": " + cmp.Or(oneLine(r.Details), r.URL)
					}
				}
			}
			return ""
		}
		for _, s := range csafStatuses {
			// One row per status and reason, listing its products.
			var reasons []string
			products := map[string][]string{}
			for _, c := range s.categories {
				for _, p := range v.ProductStatus[c] {
					r := why(s.status, p)
					if _, ok := products[r]; !ok {
						reasons = append(reasons, r)
					}
					products[r] = append(products[r], cmp.Or(names[p], p))
					if vp, ok := vexProducts(p); ok && slices.Contains(vexStatuses, s.status) {
						doc.statements = append(doc.statements, vexStatement{
							vulns: vulns, products: []vexProduct{vp}, status: s.status, why: r, time: released,
						})
					}
				}
			}
			for _, r := range reasons {
				counts[s.status]++
				doc.Rows = append(doc.Rows, Row{
					Cells:    []string{id, s.status, r, productList(products[r])},
					Severity: vexSeverity(s.status),
					Copy:     id,
				})
			}
		}
	}

	t := d.Document.Tracking
	advisory := t.ID
	if t.ID != "" && t.Version != "" {
		advisory += " version " + t.Version
	}
	if t.Status != "" && t.Status != "final" {
		advisory += " (" + t.Status + ")"
	}
	doc.Fields = append(field("Publisher", d.Document.Publisher.Name), field("Title", oneLine(d.Document.Title))...)
	doc.Fields = append(doc.Fields, field("Advisory", advisory)...)
	doc.Fields = append(doc.Fields, timeField("Released", t.CurrentReleaseDate)...)
	doc.Fields = append(doc.Fields, field("Severity", d.Document.AggregateSeverity.Text)...)
	doc.Fields = append(doc.Fields, Field{Label: "Statements", Value: statusSummary(counts)})
	return doc, nil
}

// vexProducts returns a function that turns a product ID into what a VEX
// statement is about: a relationship (a component that is part of a
// product) is the product narrowed to the component, and a product with a
// purl the artifact or package it names. A product known only by name
// cannot be told apart from other versions of it: ok is false then.
func (d *csafDocument) vexProducts() func(id string) (vexProduct, bool) {
	purls := map[string]string{}
	add := func(p csafProduct) {
		if p.ProductID != "" && p.ProductIdentificationHelper.Purl != "" {
			purls[p.ProductID] = p.ProductIdentificationHelper.Purl
		}
	}
	var walk func([]csafBranch)
	walk = func(bs []csafBranch) {
		for _, b := range bs {
			if b.Product != nil {
				add(*b.Product)
			}
			walk(b.Branches)
		}
	}
	walk(d.ProductTree.Branches)
	for _, p := range d.ProductTree.FullProductNames {
		add(p)
	}
	names := d.productNames()
	components := map[string]string{}
	for _, r := range d.ProductTree.Relationships {
		if id := r.FullProductName.ProductID; id != "" && r.ProductReference != "" {
			components[id] = r.ProductReference
		}
	}
	relatesTo := map[string]string{}
	for _, r := range d.ProductTree.Relationships {
		relatesTo[r.FullProductName.ProductID] = r.RelatesToProductReference
	}
	return func(id string) (vexProduct, bool) {
		if c, ok := components[id]; ok {
			// The component's version tells products apart; a purl of the
			// product pins it, too.
			p := vexProduct{artifact: true}
			if purl, ok := purls[relatesTo[id]]; ok {
				p = productOf(purl)
				p.artifact = true
			}
			p.subcomponents = []vexProduct{packageOf(cmp.Or(purls[c], names[c], c))}
			return p, true
		}
		if p, ok := purls[id]; ok {
			return productOf(p), true
		}
		return vexProduct{}, false
	}
}

// productNames maps product IDs to names, from the branches, the full
// product names and the relationships of the product tree.
func (d *csafDocument) productNames() map[string]string {
	names := map[string]string{}
	add := func(p csafProduct) {
		if p.ProductID != "" && p.Name != "" {
			names[p.ProductID] = p.Name
		}
	}
	var walk func([]csafBranch)
	walk = func(bs []csafBranch) {
		for _, b := range bs {
			if b.Product != nil {
				add(*b.Product)
			}
			walk(b.Branches)
		}
	}
	walk(d.ProductTree.Branches)
	for _, p := range d.ProductTree.FullProductNames {
		add(p)
	}
	for _, r := range d.ProductTree.Relationships {
		add(r.FullProductName)
	}
	return names
}

// oneLine collapses whitespace, so multi-line text fits a table cell.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
