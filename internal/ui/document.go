package ui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/opencontainers/go-digest"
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
	case oci.KindSBOM, oci.KindAttestation, oci.KindVulnReport, oci.KindVEX, oci.KindHelmChart:
		return true
	}
	return false
}

// isChartLayer reports whether a layer of m is a packaged Helm chart.
func isChartLayer(m *oci.Manifest, l ocispec.Descriptor) bool {
	return strings.Contains(l.MediaType, "helm.chart.content") ||
		(strings.Contains(m.Config.MediaType, "helm.config") && strings.Contains(l.MediaType, "tar"))
}

// documentView shows SBOMs, provenance, vulnerability reports, VEX
// documents and Helm charts: a summary and a filterable table of packages,
// materials, findings, statements or chart values. tab steps through the tables of a document (an
// SBOM that also lists vulnerabilities) and on to the next document of the
// manifest (a cosign .att with provenance and SBOM side by side). The
// comparison of two manifests is a document too (see newCompareView).
type documentView struct {
	baseView
	repo string
	// crumbName and subjectText name the view in the breadcrumbs and title;
	// titleText is the title until the document names its tables.
	crumbName, subjectText, titleText string
	// load reads the documents with the layers they came from, and the
	// index of the one to show first.
	load func(ctx context.Context, e *env) ([]documentPart, int, error)
	docs []documentPart
	// tables lists every table of every document; table is the one shown.
	tables []tableRef
	table  int
	list   *list[content.Row]
	// open handles enter on a row of a table, if the view supports it;
	// openHint describes it per table.
	open     func(table string, r content.Row) tea.Cmd
	openHint func(table string) string
	// showResolved shows the findings VEX statements resolve.
	showResolved bool
}

// documentPart is a document and the layer it came from (empty for a
// document beagle made, like a comparison).
type documentPart struct {
	doc   *content.Document
	layer ocispec.Descriptor
}

// tableRef points at a table of one of the documents.
type tableRef struct{ doc, table int }

type documentLoadedMsg struct {
	viewID int
	docs   []documentPart
	start  int
	err    error
}

func (m documentLoadedMsg) target() int { return m.viewID }

// newDocumentView shows the documents in manifest, starting with the one in
// layer, or the first if layer is nil. VEX documents attached to the
// manifest's subject, or to subjects (the subject first, then the index it
// is part of), apply to the findings of vulnerability reports.
func newDocumentView(repo string, manifest ocispec.Descriptor, layer *ocispec.Descriptor, subjects ...digest.Digest) *documentView {
	v := newTableView(repo, "content", repo+"@"+shortDigest(manifest.Digest))
	v.load = func(ctx context.Context, e *env) ([]documentPart, int, error) {
		docs, start, m, err := loadDocuments(ctx, e.client, repo, manifest, layer)
		if err != nil {
			return nil, 0, err
		}
		subjects := slices.Clone(subjects)
		if s, ok := documentSubject(m, ""); ok && !slices.Contains(subjects, s) {
			subjects = append([]digest.Digest{s}, subjects...)
		}
		return applyVEX(ctx, e.client, repo, docs, subjects), start, nil
	}
	return v
}

// singleDocument is a loader result for one document without a layer.
func singleDocument(doc *content.Document) []documentPart {
	return []documentPart{{doc: doc}}
}

// newTableView sets up a documentView without a loader.
func newTableView(repo, crumb, subject string) *documentView {
	v := &documentView{repo: repo, crumbName: crumb, subjectText: subject, titleText: crumb}
	v.list = newList(nil, func(r content.Row) []string { return r.Cells }, func(r content.Row) lipgloss.Style {
		if r.Resolved() {
			return styleMuted
		}
		return styleRow
	})
	v.list.cell = func(r content.Row, col int) *lipgloss.Style {
		cols := v.current().Columns
		if col >= len(cols) || r.Resolved() {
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
	t := v.tables[v.table]
	return v.docs[t.doc].doc.Tables()[t.table]
}

// part returns the document shown, if loaded.
func (v *documentView) part() (documentPart, bool) {
	if v.table >= len(v.tables) {
		return documentPart{}, false
	}
	return v.docs[v.tables[v.table].doc], true
}

// setDocuments shows docs, starting with the first table of docs[start].
func (v *documentView) setDocuments(docs []documentPart, start int) {
	keep := v.tables != nil // a reload stays where it was
	v.docs, v.tables = docs, nil
	for i, p := range docs {
		if i == start && !keep {
			v.table = len(v.tables)
		}
		for j := range p.doc.Tables() {
			v.tables = append(v.tables, tableRef{doc: i, table: j})
		}
	}
	v.table = min(v.table, max(len(v.tables)-1, 0))
	v.showTable()
}

// nextLabel names what tab shows next: a table of the same document, or
// the next document.
func (v *documentView) nextLabel() string { return v.tableLabel(1) }

// tableLabel names the table delta steps away: its item, or the type of
// the document it belongs to if that is another one.
func (v *documentView) tableLabel(delta int) string {
	other := v.tables[(v.table+delta+len(v.tables))%len(v.tables)]
	if other.doc != v.tables[v.table].doc {
		return v.docs[other.doc].doc.Type
	}
	return v.docs[other.doc].doc.Tables()[other.table].Item
}

// step shows the table delta steps away, wrapping around.
func (v *documentView) step(delta int) {
	if len(v.tables) > 1 {
		v.table = (v.table + delta + len(v.tables)) % len(v.tables)
		v.showTable()
	}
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
	rows := t.Rows
	if !v.showResolved {
		rows = slices.DeleteFunc(slices.Clone(rows), content.Row.Resolved)
	}
	v.list.setItems(rows)
	v.layout()
}

// openFile looks into the file a row stands for: a vendored subchart opens
// as a chart, anything else as text.
func (v *documentView) openFile(row content.Row) tea.Cmd {
	name, data := row.Cells[0], row.Content
	if !content.IsArchive(data) {
		return push(newRawTextView(name, data))
	}
	sub := newTableView(v.repo, "content", name)
	sub.load = func(context.Context, *env) ([]documentPart, int, error) {
		doc, err := content.Parse(data)
		if err != nil {
			return nil, 0, err
		}
		return []documentPart{{doc: doc}}, 0, nil
	}
	return push(sub)
}

// save offers to save the selected file of a chart, the file the current
// table shows (values.yaml) or the layer the document came from.
func (v *documentView) save() tea.Cmd {
	if row, ok := v.list.selected(); ok && row.Content != nil {
		name := row.Cells[0]
		return askSave(saveBytes(name, cmp.Or(safeFileName(path.Base(name)), "file"), row.Content))
	}
	if t := v.current(); t.Source != nil {
		return askSave(saveBytes(t.SourceName, cmp.Or(safeFileName(t.SourceName), "content"), t.Source))
	}
	if p, ok := v.part(); ok && p.layer.Digest != "" {
		what := cmp.Or(p.doc.Type, "document")
		return askSave(saveBlob(v.repo, what, blobFileName(v.repo, "", "", p.layer), p.layer))
	}
	return flash(flashInfo, "There is no file behind this view to save")
}

// resolved counts the findings of the current table that VEX resolves.
func (v *documentView) resolved() int {
	n := 0
	for _, r := range v.current().Rows {
		if r.Resolved() {
			n++
		}
	}
	return n
}

func (v *documentView) title() string {
	return cmp.Or(v.current().Item, v.titleText)
}

func (v *documentView) subject() string { return v.subjectText }

func (v *documentView) count() int {
	if v.docs == nil {
		return -1
	}
	return v.list.count()
}

func (v *documentView) hints() []hint {
	h := []hint{{"c", "copy " + copyWhat(v.current().Item)}}
	if t := v.current(); t.Source != nil {
		h = append(h, hint{"y", "raw " + t.SourceName})
	} else if p, ok := v.part(); ok && p.layer.Digest != "" && isTextual(p.layer.MediaType) {
		h = append(h, hintOf(keys.Raw))
	}
	h = append(h, hintOf(keys.Reload))
	if v.openHint != nil {
		if s := v.openHint(v.current().Item); s != "" {
			h = append([]hint{{"enter", s}}, h...)
		}
	} else if row, ok := v.list.selected(); ok && row.Content != nil {
		h = append([]hint{{"enter", "view file"}}, h...)
	}
	if n := v.resolved(); n > 0 {
		desc := fmt.Sprintf("show %d resolved by VEX", n)
		if v.showResolved {
			desc = "hide resolved by VEX"
		}
		h = append(h, hint{"a", desc})
	}
	switch {
	case len(v.tables) > 2:
		h = append([]hint{{"tab", v.nextLabel()}, {"shift+tab", v.tableLabel(-1)}}, h...)
	case len(v.tables) > 1:
		h = append([]hint{{"tab", v.nextLabel()}}, h...)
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
	case "values":
		return "key"
	case "dependencies":
		return "repository"
	case "files":
		return "path"
	case "README":
		return "line"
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
		docs, start, err := load(ctx, e)
		return documentLoadedMsg{viewID: id, docs: docs, start: start, err: err}
	}
}

// loadDocuments reads the layers of manifest that hold a document and
// returns them with the index of layer among them (0 if layer is nil), and
// the manifest. It fails if none does, or if layer does not.
func loadDocuments(ctx context.Context, c *oci.Client, repo string, manifest ocispec.Descriptor, layer *ocispec.Descriptor) ([]documentPart, int, *oci.Manifest, error) {
	m, err := c.FetchManifestReference(ctx, repo, manifest.Digest.String())
	if err != nil {
		return nil, 0, nil, err
	}
	var docs []documentPart
	start := 0
	var last error
	for _, l := range m.Layers {
		selected := layer != nil && l.Digest == layer.Digest
		if !selected && !isChartLayer(m, l) && (!isTextual(l.MediaType) || l.Size > maxDocumentSize) {
			continue
		}
		doc, err := loadLayer(ctx, c, repo, l)
		if err != nil {
			if selected {
				return nil, 0, nil, err
			}
			last = err
			continue
		}
		if selected {
			start = len(docs)
		}
		docs = append(docs, documentPart{doc: doc, layer: l})
	}
	if len(docs) > 0 {
		return docs, start, m, nil
	}
	if last == nil || errors.Is(last, content.ErrUnsupported) {
		return nil, 0, nil, errors.New("no SBOM, provenance, vulnerability report, VEX or Helm chart in this manifest")
	}
	return nil, 0, nil, last
}

// loadLayer reads and parses one layer.
func loadLayer(ctx context.Context, c *oci.Client, repo string, layer ocispec.Descriptor) (*content.Document, error) {
	data, err := c.FetchBlob(ctx, repo, layer, maxDocumentSize)
	if err != nil {
		return nil, err
	}
	return content.Parse(data)
}

func (v *documentView) update(e *env, msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case documentLoadedMsg:
		v.busy, v.err = false, msg.err
		if msg.err != nil {
			return nil
		}
		v.setDocuments(msg.docs, msg.start)
	case tea.KeyMsg:
		switch {
		case key.Matches(msg, keys.NextTable):
			v.step(1)
		case key.Matches(msg, keys.PrevTable):
			v.step(-1)
		case key.Matches(msg, keys.Reload):
			return v.init(e)
		case key.Matches(msg, keys.ToggleAll) && v.resolved() > 0:
			v.showResolved = !v.showResolved
			v.showTable()
		case key.Matches(msg, keys.Open) && v.open != nil:
			if row, ok := v.list.selected(); ok {
				return v.open(v.current().Item, row)
			}
		case key.Matches(msg, keys.Open):
			if row, ok := v.list.selected(); ok && row.Content != nil {
				return v.openFile(row)
			}
		case key.Matches(msg, keys.Raw):
			if t := v.current(); t.Source != nil {
				return push(newRawTextView(t.SourceName, t.Source))
			}
			if p, ok := v.part(); ok && p.layer.Digest != "" {
				if !isTextual(p.layer.MediaType) {
					return flash(flashWarn, "The content is binary (%s), not shown", p.layer.MediaType)
				}
				return push(newRawBlobView(v.repo, "content", p.layer))
			}
			return nil
		case key.Matches(msg, keys.Save):
			return v.save()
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
	p, ok := v.part()
	if !ok {
		return ""
	}
	fields := []summaryField{{label: "Type", value: p.doc.Type, style: &styleSubject}}
	if n := len(v.docs); n > 1 {
		fields = append(fields, summaryField{label: "Document", value: fmt.Sprintf("%d of %d in this manifest", v.tables[v.table].doc+1, n)})
	}
	for _, f := range p.doc.Fields {
		value := f.Value
		if !f.Time.IsZero() {
			value = formatTime(f.Time, f.Value)
		}
		fields = append(fields, summaryField{label: f.Label, value: value})
	}
	if len(v.tables) > 1 {
		return tabBar(v.tabLabels(), v.table, v.width) + "\n\n" + renderSummary(fields, v.width)
	}
	return renderSummary(fields, v.width)
}

// tabLabels names the tables: by their items, or by the type of their
// document if the view holds several (with the item if that document has
// several tables); repeated names get a number.
func (v *documentView) tabLabels() []string {
	labels := make([]string, len(v.tables))
	seen := map[string]int{}
	for i, t := range v.tables {
		doc := v.docs[t.doc].doc
		item := doc.Tables()[t.table].Item
		l := cmp.Or(item, doc.Type)
		if len(v.docs) > 1 {
			l = doc.Type
			if len(doc.Tables()) > 1 && item != "" {
				l += " · " + item
			}
		}
		if seen[l]++; seen[l] > 1 {
			l = fmt.Sprintf("%s %d", l, seen[l])
		}
		labels[i] = l
	}
	return labels
}

// tabBar shows all tables as tabs, the current one highlighted. If they do
// not fit, it shows those around the current one and marks the rest.
func tabBar(labels []string, current, width int) string {
	tabs := make([]string, len(labels))
	for i, l := range labels {
		tabs[i] = " " + sanitize(l, false) + " "
	}
	sep := "│"
	room := width - 6 // the indent and the markers
	lo, hi := current, current+1
	used := lipgloss.Width(tabs[current])
	for grew := true; grew; {
		grew = false
		if hi < len(tabs) && used+1+lipgloss.Width(tabs[hi]) <= room {
			used += 1 + lipgloss.Width(tabs[hi])
			hi, grew = hi+1, true
		}
		if lo > 0 && used+1+lipgloss.Width(tabs[lo-1]) <= room {
			used += 1 + lipgloss.Width(tabs[lo-1])
			lo, grew = lo-1, true
		}
	}
	var b strings.Builder
	b.WriteString(" ")
	if lo > 0 {
		b.WriteString(styleMuted.Render("‹"))
	}
	for i := lo; i < hi; i++ {
		if i > lo {
			b.WriteString(styleMuted.Render(sep))
		}
		if i == current {
			b.WriteString(styleSelected.Render(tabs[i]))
		} else {
			b.WriteString(styleHintDesc.Render(tabs[i]))
		}
	}
	if hi < len(tabs) {
		b.WriteString(styleMuted.Render("›"))
	}
	return b.String()
}

func (v *documentView) refreshRows() { v.list.refresh() }

func (v *documentView) render() string {
	switch {
	case v.err != nil:
		return centered(v.width, v.height, styleError.Render(v.err.Error()))
	case v.docs == nil:
		return centered(v.width, v.height, styleMuted.Render("Loading…"))
	}
	switch t := v.current(); {
	case len(t.Rows) == 0 && t.Item == "":
		return v.summary()
	case len(t.Rows) == 0:
		return v.summary() + "\n\n" + styleMuted.Render(fmt.Sprintf(" No %s.", t.Item))
	case len(v.list.items) == 0 && !v.showResolved:
		return v.summary() + "\n\n" + styleMuted.Render(fmt.Sprintf(" No open %s: VEX resolves all %d (a shows them).", t.Item, len(t.Rows)))
	}
	return v.summary() + "\n\n" + v.list.view()
}
