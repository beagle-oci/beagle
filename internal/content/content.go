// Package content turns supply chain documents into something to look at:
// SBOMs (SPDX, CycloneDX), build provenance (SLSA), vulnerability reports
// (SARIF, Trivy, cosign vuln attestations, CycloneDX) and VEX (OpenVEX, CSAF,
// CycloneDX), and Helm charts.
//
// Documents arrive plain or wrapped: in an in-toto statement, a DSSE
// envelope, a Sigstore bundle or any stack of these. Parse unwraps them and
// returns a Document: labeled summary fields plus a table of items.
package content

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Document is a parsed supply chain document.
type Document struct {
	// Type says what the document is, e.g. "SBOM (SPDX 2.3)".
	Type string
	// Fields summarize the document.
	Fields []Field
	// Table is the main table. More holds further tables, like the
	// vulnerabilities of an SBOM that also lists them.
	Table
	More []Table
	// Packages are the packages of an SBOM, as its table lists them; nil
	// for other documents.
	Packages []Package
	// statements are the VEX statements of a VEX document, for ApplyVEX.
	statements []vexStatement
}

// Table is a table of items.
type Table struct {
	// Item names the rows, e.g. "packages" or "findings".
	Item    string
	Columns []Column
	Rows    []Row
	// Source is the file the table shows, like a chart's values.yaml, for
	// tables made from a file that is no document of its own.
	Source     []byte
	SourceName string
}

// Tables returns the main table followed by the others.
func (d *Document) Tables() []Table {
	return append([]Table{d.Table}, d.More...)
}

// Field is a labeled summary value. Time is set for points in time, so the
// caller can format them.
type Field struct {
	Label string
	Value string
	Time  time.Time
}

// Column describes a table column. Max 0 makes it flexible.
type Column struct {
	Title string
	Max   int
}

// Row is a table row.
type Row struct {
	Cells []string
	// Severity is critical, high, medium, low or unknown for findings.
	Severity string
	// Copy is the value worth copying: a purl, a vulnerability ID, a URI.
	Copy string
	// VEX is the status of the VEX statement that covers a finding, set by
	// ApplyVEX.
	VEX string
	// Content is the file a row stands for, to look into: a text file or
	// a vendored subchart of a Helm chart.
	Content []byte
	// finding is the vulnerability finding a row shows, for ApplyVEX.
	finding *finding
}

// ErrUnsupported means the data is no document this package knows.
var ErrUnsupported = errors.New("not a supported SBOM, attestation, report or VEX document")

// ErrNoContent means the data only carries a signature, nothing to view.
var ErrNoContent = errors.New("a message signature has no content to view")

// maxDepth limits how deep wrappers may nest.
const maxDepth = 4

// Parse parses data, unwrapping Sigstore bundles, DSSE envelopes and
// in-toto statements.
func Parse(data []byte) (*Document, error) {
	return parse(data, 0)
}

func parse(data []byte, depth int) (*Document, error) {
	if depth > maxDepth {
		return nil, errors.New("too deeply wrapped")
	}
	if depth == 0 && isGzip(data) {
		return parseHelmChart(data)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	has := func(k string) bool { _, ok := top[k]; return ok }
	str := func(k string) string {
		var s string
		_ = json.Unmarshal(top[k], &s)
		return s
	}
	switch {
	case has("dsseEnvelope"): // Sigstore bundle
		return parse(top["dsseEnvelope"], depth+1)
	case has("messageSignature"):
		return nil, ErrNoContent
	case has("payloadType") && has("payload"): // DSSE envelope
		payload, err := decodeBase64(str("payload"))
		if err != nil {
			return nil, fmt.Errorf("DSSE payload: %w", err)
		}
		return parse(payload, depth+1)
	case strings.HasPrefix(str("_type"), "https://in-toto.io/Statement"):
		return parseStatement(data, depth)
	case has("spdxVersion"):
		return parseSPDX(data)
	case str("bomFormat") == "CycloneDX":
		return parseCycloneDX(data)
	case has("runs") && (str("version") == "2.1.0" || strings.Contains(str("$schema"), "sarif")):
		return parseSARIF(data)
	case has("SchemaVersion") && has("Results"):
		return parseTrivy(data)
	case strings.Contains(str("@context"), "openvex"):
		return parseOpenVEX(data)
	case csafVersion(top["document"]) != "":
		return parseCSAF(data)
	}
	return nil, ErrUnsupported
}

func decodeBase64(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not base64")
}

// Predicate types beagle understands.
const (
	predicateCosignSign = "https://sigstore.dev/cosign/sign/v1"
	predicateCosignVuln = "https://cosign.sigstore.dev/attestation/vuln/v1"
)

type statement struct {
	PredicateType string `json:"predicateType"`
	Subject       []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	Predicate json.RawMessage `json:"predicate"`
}

// parseStatement parses the predicate of an in-toto statement and adds the
// statement's own fields in front.
func parseStatement(data []byte, depth int) (*Document, error) {
	var st statement
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("in-toto statement: %w", err)
	}
	pt := st.PredicateType
	var doc *Document
	var err error
	switch {
	case strings.HasPrefix(pt, "https://spdx.dev/Document"):
		doc, err = parseSPDX(st.Predicate)
	case strings.HasPrefix(pt, "https://cyclonedx.org/bom"):
		doc, err = parseCycloneDX(st.Predicate)
	case strings.HasPrefix(pt, "https://slsa.dev/provenance/"):
		doc, err = parseProvenance(pt, st.Predicate)
	case pt == predicateCosignVuln:
		doc, err = parseCosignVuln(st.Predicate, depth)
	case strings.HasPrefix(pt, "https://openvex.dev/ns"):
		doc, err = parseOpenVEX(st.Predicate)
	case pt == predicateCosignSign:
		doc = &Document{Type: "cosign signature statement"}
	default:
		// A custom predicate (cosign attest --type custom) may still be a
		// document beagle knows, like CSAF, which has no predicate type.
		if doc, err = parse(st.Predicate, depth+1); err != nil {
			doc, err = genericPredicate(st.Predicate), nil
		}
	}
	if err != nil {
		return nil, err
	}
	head := []Field{{Label: "Predicate", Value: pt}}
	if n := len(st.Subject); n > 0 {
		s := st.Subject[0]
		subject := s.Name
		for alg, hex := range s.Digest {
			if subject != "" {
				subject += " "
			}
			subject += alg + ":" + hex
			break
		}
		if n > 1 {
			subject += fmt.Sprintf(" and %d more", n-1)
		}
		head = append(head, Field{Label: "Subject", Value: subject})
	}
	doc.Fields = append(head, doc.Fields...)
	return doc, nil
}

// genericPredicate shows an unknown predicate as flattened key/value rows.
func genericPredicate(raw json.RawMessage) *Document {
	doc := &Document{
		Type:  "in-toto statement",
		Table: Table{Item: "values", Columns: []Column{{Title: "KEY", Max: 60}, {Title: "VALUE"}}},
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return doc
	}
	flatten("", v, func(path, value string) bool {
		doc.Rows = append(doc.Rows, Row{Cells: []string{path, value}, Copy: value})
		return len(doc.Rows) < maxGenericRows
	})
	return doc
}

const maxGenericRows = 5000

// flatten walks v and reports leaf values by their dotted path until emit
// returns false.
func flatten(path string, v any, emit func(path, value string) bool) bool {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(t) {
			p := k
			if path != "" {
				p = path + "." + k
			}
			if !flatten(p, t[k], emit) {
				return false
			}
		}
		return true
	case []any:
		for i, e := range t {
			if !flatten(fmt.Sprintf("%s[%d]", path, i), e, emit) {
				return false
			}
		}
		return true
	case nil:
		return emit(path, "null")
	default:
		return emit(path, fmt.Sprint(t))
	}
}

// parseTime parses the RFC 3339 times documents use; the zero time if not.
func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// timeField is a field for a point in time, or none if s is empty.
func timeField(label, s string) []Field {
	if s == "" {
		return nil
	}
	return []Field{{Label: label, Value: s, Time: parseTime(s)}}
}

// field is a field, or none if value is empty.
func field(label, value string) []Field {
	if value == "" {
		return nil
	}
	return []Field{{Label: label, Value: value}}
}
