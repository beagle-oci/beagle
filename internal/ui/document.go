package ui

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/compare"
	"github.com/beagle-oci/beagle/internal/content"
	"github.com/beagle-oci/beagle/internal/oci"
)

// maxDocumentSize caps document downloads: SBOMs of large images run to tens
// of MiB.
const maxDocumentSize = 64 << 20

// hasContent reports whether a manifest of this kind usually carries a
// document worth viewing with v.
func hasContent(k oci.Kind) bool {
	switch k {
	case oci.KindSBOM, oci.KindAttestation, oci.KindVulnReport, oci.KindVEX:
		return true
	}
	return false
}

// documentView shows an SBOM, provenance, vulnerability report or VEX
// document: a summary and a filterable table of packages, materials,
// findings or statements. Documents with several tables (an SBOM that also
// lists vulnerabilities) switch between them with tab. The comparison of two
// manifests is a document too (see newCompareView).
type documentView struct {
	baseView
	repo string
	// crumbName and subjectText name the view in the breadcrumbs and title;
	// titleText is the title until the document names its tables.
	crumbName, subjectText, titleText string
	// load reads the document and the blob it came from, if any.
	load   func(ctx context.Context, e *env) (*content.Document, ocispec.Descriptor, error)
	source ocispec.Descriptor
	doc    *content.Document
	tables []content.Table
	// table is the index of the table shown.
	table int
	list  *list[content.Row]
	// open handles enter on a row of a table, if the view supports it;
	// openHint describes it per table.
	open     func(table string, r content.Row) tea.Cmd
	openHint func(table string) string
}

type documentLoadedMsg struct {
	viewID int
	doc    *content.Document
	source ocispec.Descriptor
	err    error
}

func (m documentLoadedMsg) target() int { return m.viewID }

func newDocumentView(repo string, manifest ocispec.Descriptor, layer *ocispec.Descriptor) *documentView {
	v := newTableView(repo, "content", repo+"@"+shortDigest(manifest.Digest))
	v.load = func(ctx context.Context, e *env) (*content.Document, ocispec.Descriptor, error) {
		return loadDocument(ctx, e.client, repo, manifest, layer)
	}
	return v
}

// newTableView sets up a documentView without a loader.
func newTableView(repo, crumb, subject string) *documentView {
	v := &documentView{repo: repo, crumbName: crumb, subjectText: subject, titleText: crumb}
	v.list = newList(nil, func(r content.Row) []string { return r.Cells }, func(content.Row) lipgloss.Style { return styleRow })
	v.list.cell = func(r content.Row, col int) *lipgloss.Style {
		cols := v.current().Columns
		if col >= len(cols) {
			return nil
		}
		switch cols[col].Title {
		case "SEVERITY", "STATUS", "DIFF":
			return severityStyle(r.Severity)
		}
		return nil
	}
	return v
}

// severityStyle colors findings like the VULNS column, and differences.
func severityStyle(s string) *lipgloss.Style {
	switch s {
	case "critical", compare.Removed:
		return &styleCritical
	case "high":
		return &styleHigh
	case "medium", compare.Changed:
		return &styleWarn
	case compare.Added:
		return &styleSigned
	}
	return nil
}

func (v *documentView) crumb() string { return v.crumbName }

// current returns the table shown.
func (v *documentView) current() content.Table {
	if v.table >= len(v.tables) {
		return content.Table{}
	}
	return v.tables[v.table]
}

// showTable puts the current table into the list.
func (v *documentView) showTable() {
	t := v.current()
	cols := make([]column, len(t.Columns))
	for i, c := range t.Columns {
		cols[i] = column{title: c.Title, max: c.Max}
		if c.Max == 0 {
			cols[i].flex = 1
		}
	}
	v.list.cols = cols
	v.list.setItems(t.Rows)
	v.layout()
}

func (v *documentView) title() string {
	return cmp.Or(v.current().Item, v.titleText)
}

func (v *documentView) subject() string { return v.subjectText }

func (v *documentView) count() int {
	if v.doc == nil {
		return -1
	}
	return v.list.count()
}

func (v *documentView) hints() []hint {
	h := []hint{{"c", "copy " + copyWhat(v.current().Item)}}
	if v.source.Digest != "" {
		h = append(h, hintOf(keys.Raw))
	}
	h = append(h, hintOf(keys.Reload))
	if v.openHint != nil {
		if s := v.openHint(v.current().Item); s != "" {
			h = append([]hint{{"enter", s}}, h...)
		}
	}
	if n := len(v.tables); n > 1 {
		h = append([]hint{{"tab", v.tables[(v.table+1)%n].Item}}, h...)
	}
	return h
}

// copyWhat names what c copies in a table of items.
func copyWhat(item string) string {
	switch item {
	case "packages":
		return "purl"
	case "findings":
		return "ID"
	case "materials":
		return "URI"
	case "statements":
		return "vulnerability"
	case compare.Layers:
		return "digest"
	case compare.Platforms:
		return "platform"
	}
	return "value"
}

func (v *documentView) setFilter(f string) { v.list.setFilter(f) }
func (v *documentView) filter() string     { return v.list.filter }

func (v *documentView) setSize(w, h int) {
	v.baseView.setSize(w, h)
	v.layout()
}

func (v *documentView) layout() {
	v.list.setSize(v.width, max(v.height-lipgloss.Height(v.summary())-1, 3))
}

func (v *documentView) init(e *env) tea.Cmd {
	v.busy, v.err = true, nil
	id, load := v.id(), v.load
	return func() tea.Msg {
		ctx, cancel := e.timeout()
		defer cancel()
		doc, source, err := load(ctx, e)
		return documentLoadedMsg{viewID: id, doc: doc, source: source, err: err}
	}
}

// loadDocument reads and parses layer, or the first layer of manifest that
// holds a document.
func loadDocument(ctx context.Context, c *oci.Client, repo string, manifest ocispec.Descriptor, layer *ocispec.Descriptor) (*content.Document, ocispec.Descriptor, error) {
	if layer != nil {
		data, err := c.FetchBlob(ctx, repo, *layer, maxDocumentSize)
		if err != nil {
			return nil, *layer, err
		}
		doc, err := content.Parse(data)
		return doc, *layer, err
	}
	m, err := c.FetchManifestReference(ctx, repo, manifest.Digest.String())
	if err != nil {
		return nil, manifest, err
	}
	var last error
	for _, l := range m.Layers {
		if !isTextual(l.MediaType) || l.Size > maxDocumentSize {
			continue
		}
		data, err := c.FetchBlob(ctx, repo, l, maxDocumentSize)
		if err != nil {
			last = err
			continue
		}
		doc, err := content.Parse(data)
		if err == nil {
			return doc, l, nil
		}
		last = err
	}
	if last == nil || errors.Is(last, content.ErrUnsupported) {
		return nil, manifest, errors.New("no SBOM, provenance, vulnerability report or VEX in this manifest")
	}
	return nil, manifest, last
}

func (v *documentView) update(e *env, msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case documentLoadedMsg:
		v.busy, v.err = false, msg.err
		if msg.err != nil {
			return nil
		}
		v.doc, v.source = msg.doc, msg.source
		v.tables = v.doc.Tables()
		v.table = min(v.table, len(v.tables)-1)
		v.showTable()
	case tea.KeyMsg:
		switch {
		case key.Matches(msg, keys.NextTable):
			if len(v.tables) > 1 {
				v.table = (v.table + 1) % len(v.tables)
				v.showTable()
			}
		case key.Matches(msg, keys.Reload):
			return v.init(e)
		case key.Matches(msg, keys.Open) && v.open != nil:
			if row, ok := v.list.selected(); ok {
				return v.open(v.current().Item, row)
			}
		case key.Matches(msg, keys.Raw):
			if v.source.Digest == "" {
				return nil
			}
			return push(newRawBlobView(v.repo, "content", v.source))
		case key.Matches(msg, keys.Copy):
			row, ok := v.list.selected()
			if !ok || row.Copy == "" {
				return nil
			}
			copyToClipboard(row.Copy)
			return flash(flashInfo, "Copied %s", row.Copy)
		default:
			v.list.update(msg)
		}
	}
	return nil
}

func (v *documentView) summary() string {
	if v.doc == nil {
		return ""
	}
	fields := []summaryField{{label: "Type", value: v.doc.Type, style: &styleSubject}}
	for _, f := range v.doc.Fields {
		value := f.Value
		if !f.Time.IsZero() {
			value = formatTime(f.Time, f.Value)
		}
		fields = append(fields, summaryField{label: f.Label, value: value})
	}
	return renderSummary(fields, v.width)
}

func (v *documentView) refreshRows() { v.list.refresh() }

func (v *documentView) render() string {
	switch {
	case v.err != nil:
		return centered(v.width, v.height, styleError.Render(v.err.Error()))
	case v.doc == nil:
		return centered(v.width, v.height, styleMuted.Render("Loading…"))
	}
	switch t := v.current(); {
	case len(t.Rows) == 0 && t.Item == "":
		return v.summary()
	case len(t.Rows) == 0:
		return v.summary() + "\n\n" + styleMuted.Render(fmt.Sprintf(" No %s.", t.Item))
	}
	return v.summary() + "\n\n" + v.list.view()
}
