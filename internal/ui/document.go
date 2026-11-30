package ui

import (
	"context"
	"errors"
	"fmt"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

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
// findings or statements.
type documentView struct {
	baseView
	repo     string
	manifest ocispec.Descriptor
	// layer is the blob to read; nil means the first readable layer.
	layer  *ocispec.Descriptor
	source ocispec.Descriptor
	doc    *content.Document
	list   *list[content.Row]
}

type documentLoadedMsg struct {
	viewID int
	doc    *content.Document
	source ocispec.Descriptor
	err    error
}

func (m documentLoadedMsg) target() int { return m.viewID }

func newDocumentView(repo string, manifest ocispec.Descriptor, layer *ocispec.Descriptor) *documentView {
	v := &documentView{repo: repo, manifest: manifest, layer: layer}
	v.list = newList(nil, func(r content.Row) []string { return r.Cells }, func(content.Row) lipgloss.Style { return styleRow })
	v.list.cell = func(r content.Row, col int) *lipgloss.Style {
		if v.doc == nil || col >= len(v.doc.Columns) {
			return nil
		}
		switch v.doc.Columns[col].Title {
		case "SEVERITY", "STATUS":
			return severityStyle(r.Severity)
		}
		return nil
	}
	return v
}

// severityStyle colors findings like the VULNS column.
func severityStyle(s string) *lipgloss.Style {
	switch s {
	case "critical":
		return &styleCritical
	case "high":
		return &styleHigh
	case "medium":
		return &styleWarn
	}
	return nil
}

func (v *documentView) crumb() string { return "content" }

func (v *documentView) title() string {
	if v.doc != nil && v.doc.Item != "" {
		return v.doc.Item
	}
	return "content"
}

func (v *documentView) subject() string {
	return v.repo + "@" + shortDigest(v.manifest.Digest)
}

func (v *documentView) count() int {
	if v.doc == nil {
		return -1
	}
	return v.list.count()
}

func (v *documentView) hints() []hint {
	return []hint{{"c", "copy " + copyWhat(v.doc)}, hintOf(keys.Raw), hintOf(keys.Reload)}
}

// copyWhat names what c copies in a document.
func copyWhat(doc *content.Document) string {
	if doc != nil {
		switch doc.Item {
		case "packages":
			return "purl"
		case "findings":
			return "ID"
		case "materials":
			return "URI"
		case "statements":
			return "vulnerability"
		}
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
	id, repo, manifest, layer := v.id(), v.repo, v.manifest, v.layer
	return func() tea.Msg {
		ctx, cancel := e.timeout()
		defer cancel()
		doc, source, err := loadDocument(ctx, e.client, repo, manifest, layer)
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
		cols := make([]column, len(v.doc.Columns))
		for i, c := range v.doc.Columns {
			cols[i] = column{title: c.Title, max: c.Max}
			if c.Max == 0 {
				cols[i].flex = 1
			}
		}
		v.list.cols = cols
		v.list.setItems(v.doc.Rows)
		v.layout()
	case tea.KeyMsg:
		switch {
		case key.Matches(msg, keys.Reload):
			return v.init(e)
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
		return centered(v.width, v.height, styleMuted.Render("Loading content…"))
	case len(v.doc.Rows) == 0 && v.doc.Item == "":
		return v.summary()
	case len(v.doc.Rows) == 0:
		return v.summary() + "\n\n" + styleMuted.Render(fmt.Sprintf(" No %s.", v.doc.Item))
	}
	return v.summary() + "\n\n" + v.list.view()
}
