package content

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// finding is a vulnerability found in a package. purl identifies the
// package where the report says.
type finding struct {
	id, severity, pkg, installed, fixed, title, purl string
}

// Severities from worst to least.
var severities = []string{"critical", "high", "medium", "low", "unknown"}

func severityRank(s string) int {
	if i := slices.Index(severities, s); i >= 0 {
		return i
	}
	return len(severities)
}

// normalizeSeverity maps tool-specific severities to the common set.
func normalizeSeverity(s string) string {
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case "critical", "high", "medium", "low":
		return s
	case "moderate":
		return "medium"
	case "negligible", "info", "informational", "none":
		return "low"
	}
	return "unknown"
}

func findingsDocument(format string, fields []Field, fs []finding) *Document {
	slices.SortStableFunc(fs, func(a, b finding) int {
		return cmp.Or(cmp.Compare(severityRank(a.severity), severityRank(b.severity)), cmp.Compare(a.id, b.id), cmp.Compare(a.pkg, b.pkg))
	})
	doc := &Document{
		Type: "Vulnerability report (" + format + ")",
		Table: Table{Item: "findings", Columns: []Column{{Title: "ID", Max: 24}, {Title: "SEVERITY", Max: 9},
			{Title: "PACKAGE", Max: 28}, {Title: "INSTALLED", Max: 20}, {Title: "FIXED", Max: 20}, {Title: "TITLE"}}},
	}
	counts := map[string]int{}
	for i, f := range fs {
		counts[f.severity]++
		doc.Rows = append(doc.Rows, Row{
			Cells:    []string{f.id, f.severity, f.pkg, f.installed, f.fixed, f.title},
			Severity: f.severity,
			Copy:     f.id,
			finding:  &fs[i],
		})
	}
	doc.Fields = append(fields, Field{Label: "Findings", Value: cmp.Or(severitySummary(counts), "none")})
	return doc
}

// severitySummary counts findings by severity, worst first.
func severitySummary(counts map[string]int) string {
	var parts []string
	for _, s := range severities {
		if n := counts[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	return strings.Join(parts, ", ")
}

// flexString accepts JSON strings and numbers, as tools disagree.
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*f = flexString(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*f = flexString(n.String())
	return nil
}

type sarifRule struct {
	ID               string `json:"id"`
	ShortDescription struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties struct {
		SecuritySeverity flexString `json:"security-severity"`
		Tags             []string   `json:"tags"`
	} `json:"properties"`
}

var (
	trivyLine = regexp.MustCompile(`(?m)^(Package|Installed Version|Fixed Version|Severity): (.*)$`)
	grypeText = regexp.MustCompile(`package: ([^,]+), version (\S+)`)
)

func parseSARIF(data []byte) (*Document, error) {
	var d struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name     string      `json:"name"`
					FullName string      `json:"fullName"`
					Version  string      `json:"version"`
					Rules    []sarifRule `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex *int   `json:"ruleIndex"`
				Level     string `json:"level"`
				Message   struct {
					Text string `json:"text"`
				} `json:"message"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("SARIF: %w", err)
	}
	var fs []finding
	var tools []string
	for _, run := range d.Runs {
		drv := run.Tool.Driver
		tools = append(tools, strings.TrimSpace(cmp.Or(drv.Name, drv.FullName)+" "+drv.Version))
		rules := map[string]sarifRule{}
		for _, r := range drv.Rules {
			rules[r.ID] = r
		}
		for _, res := range run.Results {
			rule, ok := rules[res.RuleID]
			if !ok && res.RuleIndex != nil && *res.RuleIndex >= 0 && *res.RuleIndex < len(drv.Rules) {
				rule = drv.Rules[*res.RuleIndex]
			}
			f := finding{id: cmp.Or(res.RuleID, rule.ID), title: rule.ShortDescription.Text}
			lines := map[string]string{}
			for _, m := range trivyLine.FindAllStringSubmatch(res.Message.Text, -1) {
				lines[m[1]] = strings.TrimSpace(m[2])
			}
			f.pkg, f.installed, f.fixed = lines["Package"], lines["Installed Version"], lines["Fixed Version"]
			if f.pkg == "" {
				if m := grypeText.FindStringSubmatch(res.Message.Text); m != nil {
					f.pkg, f.installed = m[1], m[2]
				}
			}
			f.severity = sarifSeverity(rule, lines["Severity"], cmp.Or(res.Level, rule.DefaultConfiguration.Level))
			fs = append(fs, f)
		}
	}
	return findingsDocument("SARIF "+d.Version, field("Scanner", strings.Join(tools, ", ")), fs), nil
}

// sarifSeverity takes the severity from a tag (Trivy), the message, the
// CVSS-based security-severity or, last, the SARIF level.
func sarifSeverity(rule sarifRule, fromMessage, level string) string {
	for _, tag := range rule.Properties.Tags {
		switch t := strings.ToLower(tag); t {
		case "critical", "high", "medium", "low":
			return t
		}
	}
	if fromMessage != "" {
		return normalizeSeverity(fromMessage)
	}
	if score, err := strconv.ParseFloat(string(rule.Properties.SecuritySeverity), 64); err == nil {
		switch {
		case score >= 9:
			return "critical"
		case score >= 7:
			return "high"
		case score >= 4:
			return "medium"
		case score > 0:
			return "low"
		}
	}
	switch level {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "note":
		return "low"
	}
	return "unknown"
}

func parseTrivy(data []byte) (*Document, error) {
	var d struct {
		ArtifactName string `json:"ArtifactName"`
		CreatedAt    string `json:"CreatedAt"`
		Results      []struct {
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				FixedVersion     string `json:"FixedVersion"`
				Severity         string `json:"Severity"`
				Title            string `json:"Title"`
				PkgIdentifier    struct {
					PURL string `json:"PURL"`
				} `json:"PkgIdentifier"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("Trivy report: %w", err) //nolint:staticcheck // ST1005: a product name
	}
	var fs []finding
	for _, r := range d.Results {
		for _, v := range r.Vulnerabilities {
			fs = append(fs, finding{id: v.VulnerabilityID, severity: normalizeSeverity(v.Severity),
				pkg: v.PkgName, installed: v.InstalledVersion, fixed: v.FixedVersion, title: v.Title, purl: v.PkgIdentifier.PURL})
		}
	}
	fields := append(field("Scanner", "Trivy"), field("Artifact", d.ArtifactName)...)
	fields = append(fields, timeField("Scanned", d.CreatedAt)...)
	return findingsDocument("Trivy JSON", fields, fs), nil
}

// parseCosignVuln reads the predicate of cosign attest --type vuln, whose
// scanner result is a report of its own (Trivy JSON or SARIF).
func parseCosignVuln(data []byte, depth int) (*Document, error) {
	var p struct {
		Scanner struct {
			URI     string          `json:"uri"`
			Version string          `json:"version"`
			Result  json.RawMessage `json:"result"`
		} `json:"scanner"`
		Metadata struct {
			ScanFinishedOn string `json:"scanFinishedOn"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("cosign vuln attestation: %w", err)
	}
	doc, err := parse(p.Scanner.Result, depth+1)
	if err != nil {
		doc = &Document{Type: "Vulnerability report"}
	}
	scanner := p.Scanner.URI
	if !strings.HasSuffix(scanner, p.Scanner.Version) {
		scanner = strings.TrimSpace(scanner + " " + p.Scanner.Version)
	}
	fields := append(field("Scanner", scanner), timeField("Scanned", p.Metadata.ScanFinishedOn)...)
	// The attestation names the scanner better than the inner report.
	doc.Fields = slices.DeleteFunc(doc.Fields, func(f Field) bool { return f.Label == "Scanner" || f.Label == "Scanned" })
	doc.Fields = append(fields, doc.Fields...)
	return doc, nil
}

func parseOpenVEX(data []byte) (*Document, error) {
	var d struct {
		Context     string `json:"@context"`
		Author      string `json:"author"`
		Timestamp   string `json:"timestamp"`
		LastUpdated string `json:"last_updated"`
		Statements  []struct {
			Vulnerability json.RawMessage `json:"vulnerability"`
			Products      json.RawMessage `json:"products"`
			// Subcomponents of all products, before OpenVEX 0.2.
			Subcomponents json.RawMessage `json:"subcomponents"`
			Status        string          `json:"status"`
			Justification string          `json:"justification"`
			Impact        string          `json:"impact_statement"`
			Action        string          `json:"action_statement"`
			Timestamp     string          `json:"timestamp"`
			LastUpdated   string          `json:"last_updated"`
		} `json:"statements"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("OpenVEX: %w", err)
	}
	doc := &Document{
		Type:  "VEX (OpenVEX " + strings.TrimPrefix(d.Context, "https://openvex.dev/ns/") + ")",
		Table: vexTable(),
	}
	counts := map[string]int{}
	for _, s := range d.Statements {
		vuln := vexName(s.Vulnerability)
		why := oneLine(cmp.Or(s.Justification, s.Impact, s.Action))
		counts[s.Status]++
		doc.Rows = append(doc.Rows, Row{
			Cells:    []string{vuln, s.Status, why, vexProducts(s.Products)},
			Severity: vexSeverity(s.Status),
			Copy:     vuln,
		})
		if !slices.Contains(vexStatuses, s.Status) {
			continue
		}
		st := vexStatement{
			vulns:    append([]string{vuln}, vexAliases(s.Vulnerability)...),
			products: openVEXProducts(s.Products, s.Subcomponents),
			status:   s.Status,
			why:      why,
			time:     parseTime(cmp.Or(s.LastUpdated, s.Timestamp, d.LastUpdated, d.Timestamp)),
		}
		doc.statements = append(doc.statements, st)
	}
	doc.Fields = append(field("Author", d.Author), timeField("Timestamp", d.Timestamp)...)
	doc.Fields = append(doc.Fields, Field{Label: "Statements", Value: statusSummary(counts)})
	return doc, nil
}

// vexTable is the table of VEX statements every VEX format shares.
func vexTable() Table {
	return Table{Item: "statements", Columns: []Column{{Title: "VULNERABILITY", Max: 24}, {Title: "STATUS", Max: 20},
		{Title: "JUSTIFICATION / ACTION"}, {Title: "PRODUCTS"}}}
}

// vexSeverity colors VEX statuses: affected like a high finding, under
// investigation like a medium one.
func vexSeverity(status string) string {
	switch status {
	case "affected":
		return "high"
	case "under_investigation":
		return "medium"
	}
	return ""
}

// statusSummary lists how many statements have each status.
func statusSummary(counts map[string]int) string {
	var parts []string
	for _, status := range sortedKeys(counts) {
		parts = append(parts, fmt.Sprintf("%s %d", status, counts[status]))
	}
	return cmp.Or(strings.Join(parts, ", "), "none")
}

// vexName reads a vulnerability: a string before OpenVEX 0.2, an object
// with a name since.
func vexName(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var v struct {
		Name string `json:"name"`
		ID   string `json:"@id"`
	}
	_ = json.Unmarshal(raw, &v)
	return cmp.Or(v.Name, v.ID)
}

// vexAliases reads the aliases of an OpenVEX 0.2 vulnerability.
func vexAliases(raw json.RawMessage) []string {
	var v struct {
		Aliases []string `json:"aliases"`
	}
	_ = json.Unmarshal(raw, &v)
	return v.Aliases
}

// openVEXComponent is a product or subcomponent of OpenVEX 0.2: an ID that
// may be a purl, and identifiers that may hold one.
type openVEXComponent struct {
	ID          string `json:"@id"`
	Identifiers struct {
		Purl string `json:"purl"`
	} `json:"identifiers"`
	Subcomponents []openVEXComponent `json:"subcomponents"`
}

func (c openVEXComponent) id() string {
	return cmp.Or(c.Identifiers.Purl, c.ID)
}

// openVEXComponents reads products or subcomponents: objects since OpenVEX
// 0.2, plain IDs before.
func openVEXComponents(raw json.RawMessage) []openVEXComponent {
	var ids []string
	if json.Unmarshal(raw, &ids) == nil {
		cs := make([]openVEXComponent, len(ids))
		for i, id := range ids {
			cs[i].ID = id
		}
		return cs
	}
	var cs []openVEXComponent
	_ = json.Unmarshal(raw, &cs)
	return cs
}

// openVEXProducts reads the products of a statement with their
// subcomponents, which older documents list on the statement.
func openVEXProducts(products, subcomponents json.RawMessage) []vexProduct {
	shared := openVEXComponents(subcomponents)
	var out []vexProduct
	for _, c := range openVEXComponents(products) {
		p := productOf(c.id())
		for _, s := range append(c.Subcomponents, shared...) {
			p.subcomponents = append(p.subcomponents, packageOf(s.id()))
		}
		if len(p.subcomponents) > 0 {
			// Subcomponents narrow a product to its packages.
			p.artifact = true
		}
		out = append(out, p)
	}
	if len(out) == 0 && len(shared) > 0 {
		p := vexProduct{artifact: true}
		for _, s := range shared {
			p.subcomponents = append(p.subcomponents, packageOf(s.id()))
		}
		out = append(out, p)
	}
	return out
}

// vexProducts names the first product and counts the rest.
func vexProducts(raw json.RawMessage) string {
	var ids []string
	var ss []string
	if json.Unmarshal(raw, &ss) == nil {
		ids = ss
	} else {
		var objs []struct {
			ID string `json:"@id"`
		}
		_ = json.Unmarshal(raw, &objs)
		for _, o := range objs {
			ids = append(ids, o.ID)
		}
	}
	return productList(ids)
}

// productList names the first product and counts the rest.
func productList(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return fmt.Sprintf("%s +%d", names[0], len(names)-1)
}
