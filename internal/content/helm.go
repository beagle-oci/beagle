package content

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Helm charts are read in memory, never unpacked to disk, and nothing in
// them is rendered or run: beagle shows Chart.yaml, the dependencies, the
// default values, the files and the README.

// Limits for chart archives; variables for the tests.
var (
	// maxChartUnpacked caps what a chart may unpack to, against gzip bombs.
	maxChartUnpacked int64 = 128 << 20
	// maxChartFiles caps the entries of a chart archive.
	maxChartFiles = 20000
	// maxValueRows caps the rows of the values table; YAML aliases could
	// multiply them otherwise.
	maxValueRows = 10000
	// maxChartView caps the text files kept to look into, maxSubchart the
	// vendored subcharts, and maxChartKept all of them.
	maxChartView       = 1 << 20
	maxSubchart  int64 = 16 << 20
	maxChartKept       = 32 << 20
)

const (
	// maxChartText caps the files beagle reads (Chart.yaml, values.yaml,
	// README).
	maxChartText = 4 << 20
	// readmeWidth wraps README lines, which a table cell cannot.
	readmeWidth = 100
)

// isGzip reports whether data starts like a gzip stream.
func isGzip(data []byte) bool {
	return len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b
}

// IsArchive reports whether data is a gzip archive, like a packaged chart,
// rather than a document or text.
func IsArchive(data []byte) bool { return isGzip(data) }

// helmChartFile is Chart.yaml, and requirements.yaml of apiVersion v1
// charts for the dependencies.
type helmChartFile struct {
	APIVersion   string `yaml:"apiVersion"`
	Name         string `yaml:"name"`
	Version      string `yaml:"version"`
	AppVersion   string `yaml:"appVersion"`
	Description  string `yaml:"description"`
	Type         string `yaml:"type"`
	KubeVersion  string `yaml:"kubeVersion"`
	Home         string `yaml:"home"`
	Deprecated   bool   `yaml:"deprecated"`
	Sources      []string
	Keywords     []string
	Maintainers  []struct{ Name, Email, URL string }
	Dependencies []helmDependency
}

type helmDependency struct {
	Name       string   `yaml:"name"`
	Version    string   `yaml:"version"`
	Repository string   `yaml:"repository"`
	Condition  string   `yaml:"condition"`
	Alias      string   `yaml:"alias"`
	Tags       []string `yaml:"tags"`
}

// chartFile is an entry of a chart archive; content is kept for text files
// and vendored subcharts.
type chartFile struct {
	name    string
	size    int64
	content []byte
}

// isSubchartArchive reports whether a file is a vendored subchart.
func isSubchartArchive(name string) bool {
	return strings.HasPrefix(name, "charts/") && strings.HasSuffix(name, ".tgz")
}

// isText reports whether data is UTF-8 text without NUL bytes.
func isText(data []byte) bool {
	return utf8.Valid(data) && !bytes.Contains(data, []byte{0})
}

// parseHelmChart reads a packaged chart (helm package, helm push).
func parseHelmChart(data []byte) (*Document, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	limited := &io.LimitedReader{R: zr, N: maxChartUnpacked + 1}
	tr := tar.NewReader(limited)
	var files []chartFile
	texts := map[string][]byte{}
	root, kept := "", 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if limited.N <= 0 {
				return nil, fmt.Errorf("the chart unpacks to more than %d MiB", maxChartUnpacked>>20)
			}
			return nil, fmt.Errorf("%w: %v", ErrUnsupported, err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if len(files) == maxChartFiles {
			return nil, fmt.Errorf("the chart has more than %d files", maxChartFiles)
		}
		// helm package puts everything under a directory named after the
		// chart.
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		top, rel, nested := strings.Cut(name, "/")
		if root == "" && nested {
			root = top
		}
		if nested && top == root {
			name = rel
		}
		f := chartFile{name: name, size: h.Size}
		want := wantChartText(name) && h.Size <= maxChartText
		subchart := isSubchartArchive(name) && h.Size <= maxSubchart
		if want || subchart || h.Size <= int64(maxChartView) {
			b, err := io.ReadAll(io.LimitReader(tr, max(maxSubchart, maxChartText)))
			if err != nil {
				return nil, fmt.Errorf("%s: %v", name, err)
			}
			if want {
				texts[name] = b
			}
			if kept+len(b) <= maxChartKept && (subchart || (len(b) <= maxChartView && isText(b))) {
				f.content, kept = b, kept+len(b)
			}
		}
		files = append(files, f)
	}
	if limited.N <= 0 {
		return nil, fmt.Errorf("the chart unpacks to more than %d MiB", maxChartUnpacked>>20)
	}
	chartYAML, ok := texts["Chart.yaml"]
	if !ok {
		return nil, fmt.Errorf("%w: no Chart.yaml in the archive", ErrUnsupported)
	}
	var chart helmChartFile
	if err := yaml.Unmarshal(chartYAML, &chart); err != nil {
		return nil, fmt.Errorf("Chart.yaml: %w", err) //nolint:staticcheck // ST1005: a file name
	}
	deps, depsSource := chart.Dependencies, "Chart.yaml"
	if req, ok := texts["requirements.yaml"]; ok && len(deps) == 0 {
		var r helmChartFile
		if err := yaml.Unmarshal(req, &r); err == nil {
			deps, depsSource = r.Dependencies, "requirements.yaml"
		}
	}
	locked := map[string]string{}
	for _, lock := range []string{"Chart.lock", "requirements.lock"} {
		var l helmChartFile
		if yaml.Unmarshal(texts[lock], &l) == nil {
			for _, d := range l.Dependencies {
				locked[d.Name] = d.Version
			}
		}
	}

	doc := &Document{Type: "Helm chart (apiVersion " + cmp.Or(chart.APIVersion, "v1") + ")"}
	doc.Fields = append(doc.Fields, field("Name", chart.Name)...)
	doc.Fields = append(doc.Fields, field("Version", chart.Version)...)
	doc.Fields = append(doc.Fields, field("App version", chart.AppVersion)...)
	chartType := chart.Type
	if chartType == "" && chart.APIVersion == "v2" {
		chartType = "application"
	}
	doc.Fields = append(doc.Fields, field("Chart type", chartType)...)
	doc.Fields = append(doc.Fields, field("Description", oneLine(chart.Description))...)
	if chart.Deprecated {
		doc.Fields = append(doc.Fields, Field{Label: "Deprecated", Value: "yes"})
	}
	doc.Fields = append(doc.Fields, field("Kubernetes", chart.KubeVersion)...)
	doc.Fields = append(doc.Fields, field("Home", chart.Home)...)
	doc.Fields = append(doc.Fields, field("Sources", strings.Join(chart.Sources, ", "))...)
	var maintainers []string
	for _, m := range chart.Maintainers {
		if s := strings.TrimSpace(m.Name + cond(m.Email != "", " <"+m.Email+">")); s != "" {
			maintainers = append(maintainers, s)
		}
	}
	doc.Fields = append(doc.Fields, field("Maintainers", strings.Join(maintainers, ", "))...)
	doc.Fields = append(doc.Fields, field("Keywords", strings.Join(chart.Keywords, ", "))...)
	doc.Fields = append(doc.Fields, field("Contents", chartContents(files, len(deps)))...)

	values, err := valuesTable(texts["values.yaml"])
	if err != nil {
		doc.Fields = append(doc.Fields, Field{Label: "Values", Value: "values.yaml does not parse: " + oneLine(err.Error())})
	}
	// The files come first: they lead into everything else.
	doc.Table = fileTable(files)
	doc.Source, doc.SourceName = chartYAML, "Chart.yaml"
	doc.More = append(doc.More, values, dependencyTable(deps, locked, depsSource, texts[depsSource]))
	if name, readme := chartReadme(texts); readme != nil {
		doc.More = append(doc.More, readmeTable(name, readme))
	}
	return doc, nil
}

func cond(ok bool, s string) string {
	if ok {
		return s
	}
	return ""
}

// wantChartText reports whether beagle reads a file of the chart: its own
// Chart.yaml, values, dependency files and README, not those of subcharts.
func wantChartText(name string) bool {
	switch name {
	case "Chart.yaml", "values.yaml", "requirements.yaml", "Chart.lock", "requirements.lock":
		return true
	}
	return !strings.Contains(name, "/") && strings.HasPrefix(strings.ToUpper(name), "README")
}

// chartReadme picks the chart's README, Markdown first.
func chartReadme(texts map[string][]byte) (string, []byte) {
	var names []string
	for n := range texts {
		if strings.HasPrefix(strings.ToUpper(n), "README") {
			names = append(names, n)
		}
	}
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(rankReadme(a), rankReadme(b)), cmp.Compare(a, b))
	})
	if len(names) == 0 {
		return "", nil
	}
	return names[0], texts[names[0]]
}

func rankReadme(name string) int {
	if strings.HasSuffix(strings.ToLower(name), ".md") {
		return 0
	}
	return 1
}

// chartFileKind names what a file of a chart is for.
func chartFileKind(name string) string {
	dir, base := path.Split(name)
	switch {
	case strings.HasPrefix(name, "charts/"):
		return "subchart"
	case strings.HasPrefix(name, "crds/"):
		return "CRD"
	case name == "templates/NOTES.txt":
		return "notes"
	case strings.HasPrefix(name, "templates/tests/"):
		return "test"
	case strings.HasPrefix(name, "templates/") && strings.HasPrefix(base, "_"):
		return "helper"
	case strings.HasPrefix(name, "templates/"):
		return "template"
	case dir != "":
		return "file"
	}
	switch {
	case name == "Chart.yaml":
		return "chart"
	case name == "values.yaml":
		return "values"
	case name == "values.schema.json":
		return "schema"
	case name == "Chart.lock" || strings.HasPrefix(name, "requirements."):
		return "dependencies"
	case strings.HasPrefix(strings.ToUpper(name), "README"):
		return "readme"
	}
	return "file"
}

// chartContents sums up the files of a chart.
func chartContents(files []chartFile, deps int) string {
	counts := map[string]int{}
	subcharts := map[string]bool{}
	for _, f := range files {
		counts[chartFileKind(f.name)]++
		if rest, ok := strings.CutPrefix(f.name, "charts/"); ok {
			name, _, _ := strings.Cut(rest, "/")
			subcharts[name] = true
		}
	}
	var parts []string
	add := func(n int, one, many string) {
		switch {
		case n == 1:
			parts = append(parts, "1 "+one)
		case n > 1:
			parts = append(parts, fmt.Sprintf("%d %s", n, many))
		}
	}
	add(counts["template"], "template", "templates")
	add(counts["CRD"], "CRD", "CRDs")
	add(counts["test"], "test", "tests")
	add(deps, "dependency", "dependencies")
	add(len(subcharts), "vendored subchart", "vendored subcharts")
	if counts["schema"] > 0 {
		parts = append(parts, "values schema")
	}
	return strings.Join(parts, ", ")
}

func fileTable(files []chartFile) Table {
	t := Table{Item: "files", Columns: []Column{{Title: "PATH"}, {Title: "KIND", Max: 12}, {Title: "SIZE", Max: 10}}}
	sorted := slices.Clone(files)
	slices.SortFunc(sorted, func(a, b chartFile) int { return cmp.Compare(a.name, b.name) })
	for _, f := range sorted {
		t.Rows = append(t.Rows, Row{Cells: []string{f.name, chartFileKind(f.name), humanBytes(f.size)}, Copy: f.name, Content: f.content})
	}
	return t
}

// humanBytes formats a file size.
func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func dependencyTable(deps []helmDependency, locked map[string]string, source string, raw []byte) Table {
	t := Table{Item: "dependencies", Source: raw, SourceName: source, Columns: []Column{
		{Title: "NAME", Max: 32}, {Title: "VERSION", Max: 16}, {Title: "LOCKED", Max: 16}, {Title: "REPOSITORY"}, {Title: "CONDITION", Max: 32},
	}}
	for _, d := range deps {
		name := d.Name
		if d.Alias != "" {
			name += " as " + d.Alias
		}
		condition := d.Condition
		if len(d.Tags) > 0 {
			condition = strings.TrimPrefix(condition+", tags "+strings.Join(d.Tags, ", "), ", ")
		}
		ref := d.Repository
		if strings.HasPrefix(ref, "oci://") {
			ref = strings.TrimSuffix(ref, "/") + "/" + d.Name
		}
		t.Rows = append(t.Rows, Row{Cells: []string{name, d.Version, locked[d.Name], d.Repository, condition}, Copy: ref})
	}
	return t
}

func readmeTable(name string, readme []byte) Table {
	t := Table{Item: "README", Source: readme, SourceName: name, Columns: []Column{{Title: strings.ToUpper(name)}}}
	for _, line := range strings.Split(strings.ReplaceAll(string(readme), "\r\n", "\n"), "\n") {
		for _, l := range wrapLine(strings.ReplaceAll(line, "\t", "    "), readmeWidth) {
			t.Rows = append(t.Rows, Row{Cells: []string{l}, Copy: l})
		}
	}
	// Trailing empty lines say nothing.
	for len(t.Rows) > 0 && strings.TrimSpace(t.Rows[len(t.Rows)-1].Cells[0]) == "" {
		t.Rows = t.Rows[:len(t.Rows)-1]
	}
	return t
}

// wrapLine breaks a line at spaces so its parts fit width runes, keeping
// the indentation of continued lines.
func wrapLine(line string, width int) []string {
	var out []string
	indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
	for len([]rune(line)) > width {
		r := []rune(line)
		cut := strings.LastIndex(string(r[:width]), " ")
		if cut <= len(indent) {
			out = append(out, string(r[:width]))
			line = indent + string(r[width:])
			continue
		}
		out = append(out, line[:cut])
		line = indent + strings.TrimLeft(line[cut:], " ")
	}
	return append(out, line)
}

// valuesTable flattens values.yaml into one row per value, keyed like
// helm --set (image.tag, args[0]), with the comments above or beside a key
// as its description.
func valuesTable(raw []byte) (Table, error) {
	t := Table{Item: "values", Source: raw, SourceName: "values.yaml", Columns: []Column{
		{Title: "KEY", Max: 48}, {Title: "VALUE", Max: 40}, {Title: "DESCRIPTION"},
	}}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return t, err
	}
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		w := valuesWalker{table: &t}
		w.walk("", root.Content[0], "", 0)
	}
	return t, nil
}

type valuesWalker struct {
	table *Table
}

func (w *valuesWalker) add(key, value, comment string) bool {
	if len(w.table.Rows) >= maxValueRows {
		return false
	}
	w.table.Rows = append(w.table.Rows, Row{Cells: []string{key, value, comment}, Copy: key})
	return true
}

// walk adds the rows of node under key.
func (w *valuesWalker) walk(key string, n *yaml.Node, comment string, depth int) {
	if depth > 32 || len(w.table.Rows) >= maxValueRows {
		return
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	switch {
	case n.Kind == yaml.MappingNode && len(n.Content) > 0:
		if key != "" && comment != "" && !w.add(key, "", comment) {
			return
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			name := strings.NewReplacer(".", `\.`, ",", `\,`).Replace(k.Value)
			if key != "" {
				name = key + "." + name
			}
			w.walk(name, v, valueComment(k, v), depth+1)
		}
	case n.Kind == yaml.SequenceNode && len(n.Content) > 0:
		if key != "" && comment != "" && !w.add(key, "", comment) {
			return
		}
		for i, v := range n.Content {
			w.walk(fmt.Sprintf("%s[%d]", key, i), v, valueComment(nil, v), depth+1)
		}
	default:
		w.add(key, scalarValue(n), comment)
	}
}

// scalarValue shows a value like YAML would, on one line.
func scalarValue(n *yaml.Node) string {
	switch {
	case n.Kind == yaml.MappingNode:
		return "{}"
	case n.Kind == yaml.SequenceNode:
		return "[]"
	case n.Tag == "!!null":
		return "null"
	case n.Tag == "!!str" && n.Value == "":
		return `""`
	}
	first, rest, multi := strings.Cut(strings.TrimRight(n.Value, "\n"), "\n")
	if multi && rest != "" {
		return first + " …"
	}
	return first
}

// yamlLike matches comment lines that are commented-out YAML rather than
// prose, like "# limits:" or "#   cpu: 100m".
var yamlLike = regexp.MustCompile(`^(- |[\w.\-/"']+:(\s|$))`)

// valueComment returns the description of a value: the helm-docs comment
// ("# -- …") above its key if there is one, else the last paragraph of the
// comment above it without commented-out YAML, and a comment beside it.
func valueComment(k, v *yaml.Node) string {
	var head, line string
	if k != nil {
		head, line = k.HeadComment, k.LineComment
	} else {
		head = v.HeadComment
	}
	line = cmp.Or(line, v.LineComment)
	var lines []string
	for _, l := range strings.Split(head, "\n") {
		lines = append(lines, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "#")))
	}
	var keep []string
	if i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "-- ") || l == "--" }); i >= 0 {
		// helm-docs: the description starts at the last "# --".
		for j := len(lines) - 1; j >= 0; j-- {
			if strings.HasPrefix(lines[j], "-- ") || lines[j] == "--" {
				i = j
				break
			}
		}
		keep = append(keep, strings.TrimPrefix(lines[i], "--"))
		for _, l := range lines[i+1:] {
			if strings.HasPrefix(l, "@") {
				break
			}
			keep = append(keep, l)
		}
	} else {
		start := 0
		for i, l := range lines {
			if l == "" {
				start = i + 1
			}
		}
		for _, l := range lines[start:] {
			if !yamlLike.MatchString(l) && !strings.HasPrefix(l, "@") {
				keep = append(keep, l)
			}
		}
	}
	if l := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#")); l != "" {
		keep = append(keep, strings.TrimPrefix(l, "-- "))
	}
	return strings.Join(strings.Fields(strings.Join(keep, " ")), " ")
}
