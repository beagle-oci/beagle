package content

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"slices"
	"strings"
	"testing"
)

// chartArchive packs files like helm package does, under dir/.
func chartArchive(t *testing.T, dir string, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		name := n
		if dir != "" {
			name = dir + "/" + n
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(files[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.WriteHeader(&tar.Header{Name: dir + "/templates/", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const demoChartYAML = `apiVersion: v2
name: demo
version: 1.2.3
appVersion: "4.5"
description: |
  A demo chart
  for beagle.
kubeVersion: ">=1.28.0"
home: https://beagle.example
sources: [https://github.com/beagle-oci/demo]
keywords: [demo, web]
maintainers:
  - name: Jane
    email: jane@beagle.example
  - name: Bob
dependencies:
  - name: redis
    version: "~19.0"
    repository: oci://registry-1.docker.io/bitnamicharts/
    condition: redis.enabled
    alias: cache
  - name: common
    version: 2.x.x
    repository: https://charts.bitnami.com/bitnami
    tags: [infra, base]
`

const demoValues = `# Default values for demo.
# This is a YAML-formatted file.

# -- How many pods
replicaCount: 2

image:
  # The image to run.
  repository: nginx
  tag: ""  # defaults to the appVersion
  pullPolicy: IfNotPresent

# Ingress for the web UI.
ingress:
  enabled: false
  annotations:
    prometheus.io/scrape: "true"
  hosts:
    - host: chart-example.local
      paths: ["/"]

# resources:
#   limits:
#     cpu: 100m
resources: {}
tolerations: []
nodeSelector: ~
extraArgs: [--verbose, --color]
script: |
  echo one
  echo two
# -- Settings shared by containers
# @default -- see values.yaml
base: &base
  user: 1000
web: *base
`

func demoChart(t *testing.T) []byte {
	return chartArchive(t, "demo", map[string]string{
		"Chart.yaml":                     demoChartYAML,
		"Chart.lock":                     "dependencies:\n- name: redis\n  version: 19.0.2\n- name: common\n  version: 2.20.0\n",
		"values.yaml":                    demoValues,
		"values.schema.json":             "{}",
		"README.md":                      "# demo\n\n" + strings.Repeat("word ", 30) + "\n  indented " + strings.Repeat("x", 120) + "\n\n\n",
		"README.txt":                     "plain",
		"templates/deployment.yaml":      "kind: Deployment",
		"templates/service.yaml":         "kind: Service",
		"templates/_helpers.tpl":         "{{- define \"x\" -}}{{- end -}}",
		"templates/NOTES.txt":            "Thanks",
		"templates/tests/test-conn.yaml": "kind: Pod",
		"crds/widget.yaml":               "kind: CustomResourceDefinition",
		"charts/common-2.20.0.tgz":       "tgz",
		"charts/redis/Chart.yaml":        "name: redis",
		"charts/redis/README.md":         "subchart readme",
		"ci/values-test.yaml":            "a: b",
		".helmignore":                    "*.tmp",
	})
}

func tableRows(t *testing.T, doc *Document, item string) map[string]Row {
	t.Helper()
	i := slices.IndexFunc(doc.Tables(), func(t Table) bool { return t.Item == item })
	if i < 0 {
		t.Fatalf("no %s table", item)
	}
	rows := map[string]Row{}
	for _, r := range doc.Tables()[i].Rows {
		rows[r.Cells[0]] = r
	}
	return rows
}

func TestHelmChart(t *testing.T) {
	doc := parseOK(t, demoChart(t))
	if doc.Type != "Helm chart (apiVersion v2)" {
		t.Errorf("type %q", doc.Type)
	}
	for label, want := range map[string]string{
		"Name":        "demo",
		"Version":     "1.2.3",
		"App version": "4.5",
		"Chart type":  "application",
		"Description": "A demo chart for beagle.",
		"Kubernetes":  ">=1.28.0",
		"Home":        "https://beagle.example",
		"Sources":     "https://github.com/beagle-oci/demo",
		"Maintainers": "Jane <jane@beagle.example>, Bob",
		"Keywords":    "demo, web",
		"Contents":    "2 templates, 1 CRD, 1 test, 2 dependencies, 2 vendored subcharts, values schema",
	} {
		if got := fieldValue(doc, label); got != want {
			t.Errorf("%s: %q, want %q", label, got, want)
		}
	}
	if fieldValue(doc, "Deprecated") != "" || fieldValue(doc, "Values") != "" {
		t.Error("unexpected fields")
	}

	// The files come first, then values, dependencies and README.
	var items []string
	for _, tbl := range doc.Tables() {
		items = append(items, tbl.Item)
	}
	if !slices.Equal(items, []string{"files", "values", "dependencies", "README"}) || doc.SourceName != "Chart.yaml" {
		t.Errorf("tables %q, source %q", items, doc.SourceName)
	}
	if v := doc.More[0]; v.SourceName != "values.yaml" || string(v.Source) != demoValues {
		t.Errorf("values table %q", v.SourceName)
	}
	values := tableRows(t, doc, "values")
	for key, want := range map[string][2]string{
		"replicaCount":     {"2", "How many pods"},
		"image.repository": {"nginx", "The image to run."},
		"image.tag":        {`""`, "defaults to the appVersion"},
		"image.pullPolicy": {"IfNotPresent", ""},
		"ingress":          {"", "Ingress for the web UI."},
		"ingress.enabled":  {"false", ""},
		`ingress.annotations.prometheus\.io/scrape`: {"true", ""},
		"ingress.hosts[0].host":                     {"chart-example.local", ""},
		"ingress.hosts[0].paths[0]":                 {"/", ""},
		"resources":                                 {"{}", ""},
		"tolerations":                               {"[]", ""},
		"nodeSelector":                              {"null", ""},
		"extraArgs[1]":                              {"--color", ""},
		"script":                                    {"echo one …", ""},
		"base":                                      {"", "Settings shared by containers"},
		"base.user":                                 {"1000", ""},
		"web.user":                                  {"1000", ""},
	} {
		r, ok := values[key]
		if !ok {
			t.Errorf("no value %s", key)
			continue
		}
		if r.Cells[1] != want[0] || r.Cells[2] != want[1] || r.Copy != key {
			t.Errorf("%s: %q %q, want %q %q", key, r.Cells[1], r.Cells[2], want[0], want[1])
		}
	}
	if _, ok := values["image"]; ok {
		t.Error("a map without a comment has no row")
	}

	deps := tableRows(t, doc, "dependencies")
	if r := deps["redis as cache"]; r.Cells[1] != "~19.0" || r.Cells[2] != "19.0.2" || r.Cells[4] != "redis.enabled" ||
		r.Copy != "oci://registry-1.docker.io/bitnamicharts/redis" {
		t.Errorf("redis %q %q", r.Cells, r.Copy)
	}
	if r := deps["common"]; r.Cells[4] != "tags infra, base" || r.Copy != "https://charts.bitnami.com/bitnami" || r.Cells[2] != "2.20.0" {
		t.Errorf("common %q %q", r.Cells, r.Copy)
	}

	files := tableRows(t, doc, "files")
	for name, kind := range map[string]string{
		"Chart.yaml": "chart", "Chart.lock": "dependencies", "values.yaml": "values", "values.schema.json": "schema",
		"README.md": "readme", "templates/deployment.yaml": "template", "templates/_helpers.tpl": "helper",
		"templates/NOTES.txt": "notes", "templates/tests/test-conn.yaml": "test", "crds/widget.yaml": "CRD",
		"charts/common-2.20.0.tgz": "subchart", "charts/redis/Chart.yaml": "subchart", "ci/values-test.yaml": "file", ".helmignore": "file",
	} {
		if got := files[name]; got.Cells[1] != kind || got.Copy != name {
			t.Errorf("%s: kind %q", name, got.Cells[1])
		}
	}
	if !strings.HasSuffix(files["Chart.yaml"].Cells[2], " B") {
		t.Errorf("size %q", files["Chart.yaml"].Cells[2])
	}
	// Text files and vendored subcharts can be looked into.
	if string(files["templates/deployment.yaml"].Content) != "kind: Deployment" || string(files["charts/common-2.20.0.tgz"].Content) != "tgz" ||
		string(files["charts/redis/README.md"].Content) != "subchart readme" {
		t.Error("file contents")
	}

	readme := doc.More[len(doc.More)-1]
	if readme.Item != "README" || readme.SourceName != "README.md" || readme.Columns[0].Title != "README.MD" {
		t.Fatalf("README table %q %q", readme.Item, readme.SourceName)
	}
	var lines []string
	for _, r := range readme.Rows {
		lines = append(lines, r.Cells[0])
	}
	if len(lines) != 7 || lines[0] != "# demo" || len(lines[2]) > readmeWidth || !strings.HasPrefix(lines[5], "  ") || strings.TrimSpace(lines[len(lines)-1]) == "" {
		t.Errorf("README lines %q", lines)
	}
}

func TestHelmChartV1(t *testing.T) {
	doc := parseOK(t, chartArchive(t, "old", map[string]string{
		"Chart.yaml":        "name: old\nversion: 0.1.0\ndeprecated: true\n",
		"requirements.yaml": "dependencies:\n- name: mysql\n  version: 1.x\n  repository: https://example.com/charts\n",
		"requirements.lock": "dependencies:\n- name: mysql\n  version: 1.6.9\n",
		"values.yaml":       "",
	}))
	if doc.Type != "Helm chart (apiVersion v1)" || fieldValue(doc, "Chart type") != "" || fieldValue(doc, "Deprecated") != "yes" {
		t.Errorf("v1 chart %q %+v", doc.Type, doc.Fields)
	}
	deps := tableRows(t, doc, "dependencies")
	if r := deps["mysql"]; r.Cells[2] != "1.6.9" {
		t.Errorf("mysql %q", r.Cells)
	}
	if deps := doc.More[1]; deps.SourceName != "requirements.yaml" {
		t.Errorf("dependencies come from %q", deps.SourceName)
	}
	if len(doc.More[0].Rows) != 0 || len(doc.More) != 2 {
		t.Errorf("values %d, tables %d", len(doc.More[0].Rows), len(doc.More))
	}
	// A chart packed without the usual directory.
	flat := parseOK(t, chartArchive(t, "", map[string]string{"Chart.yaml": "name: flat\nversion: 1.0.0\n", "values.yaml": "a: 1"}))
	if fieldValue(flat, "Name") != "flat" || len(flat.More[0].Rows) != 1 {
		t.Errorf("flat chart %+v", flat.Fields)
	}
}

func TestHelmChartErrors(t *testing.T) {
	gz := func(data []byte) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write(data)
		_ = zw.Close()
		return buf.Bytes()
	}
	if _, err := Parse(gz([]byte("not a tar archive at all, just text that is long enough"))); !errors.Is(err, ErrUnsupported) {
		t.Errorf("not a tar: %v", err)
	}
	if _, err := Parse([]byte{0x1f, 0x8b, 0x00}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("broken gzip: %v", err)
	}
	if _, err := Parse(chartArchive(t, "x", map[string]string{"values.yaml": "a: 1"})); !errors.Is(err, ErrUnsupported) {
		t.Errorf("no Chart.yaml: %v", err)
	}
	if _, err := Parse(chartArchive(t, "x", map[string]string{"Chart.yaml": "name: [x"})); err == nil || errors.Is(err, ErrUnsupported) {
		t.Errorf("broken Chart.yaml: %v", err)
	}
	doc := parseOK(t, chartArchive(t, "x", map[string]string{"Chart.yaml": "name: x", "values.yaml": "a: [1"}))
	if !strings.HasPrefix(fieldValue(doc, "Values"), "values.yaml does not parse") {
		t.Errorf("broken values: %+v", doc.Fields)
	}

	defer func(unpacked int64, files, rows int) {
		maxChartUnpacked, maxChartFiles, maxValueRows = unpacked, files, rows
	}(maxChartUnpacked, maxChartFiles, maxValueRows)
	maxChartUnpacked = 1000
	if _, err := Parse(chartArchive(t, "x", map[string]string{"Chart.yaml": "name: x", "big": strings.Repeat("0", 5000)})); err == nil || !strings.Contains(err.Error(), "unpacks to more than") {
		t.Errorf("gzip bomb: %v", err)
	}
	maxChartUnpacked = 1 << 20
	maxChartFiles = 2
	if _, err := Parse(chartArchive(t, "x", map[string]string{"Chart.yaml": "name: x", "a": "", "b": ""})); err == nil || !strings.Contains(err.Error(), "more than 2 files") {
		t.Errorf("too many files: %v", err)
	}
	maxChartFiles = 100
	// Binary files, files over the size for viewing and files beyond the
	// total kept have no content.
	defer func(view, kept int) { maxChartView, maxChartKept = view, kept }(maxChartView, maxChartKept)
	maxChartView, maxChartKept = 10, 30
	doc = parseOK(t, chartArchive(t, "x", map[string]string{
		"Chart.yaml": "name: x", "a.bin": "a\x00b", "b.txt": "0123456789", "c.txt": "012345678901", "d.txt": "0123456789", "e.txt": "0123456789",
	}))
	files := tableRows(t, doc, "files")
	if files["a.bin"].Content != nil || files["b.txt"].Content == nil || files["c.txt"].Content != nil || files["d.txt"].Content == nil || files["e.txt"].Content != nil {
		t.Errorf("contents: bin %q b %q c %q d %q e %q", files["a.bin"].Content, files["b.txt"].Content, files["c.txt"].Content, files["d.txt"].Content, files["e.txt"].Content)
	}
	if !IsArchive(chartArchive(t, "x", nil)) || IsArchive([]byte("text")) {
		t.Error("IsArchive")
	}
	maxValueRows = 50
	// Aliases multiply: 10 × 10 × 10 values.
	bomb := "a: &a [1,2,3,4,5,6,7,8,9,0]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n"
	doc = parseOK(t, chartArchive(t, "x", map[string]string{"Chart.yaml": "name: x", "values.yaml": bomb}))
	if len(doc.More[0].Rows) != 50 {
		t.Errorf("alias bomb: %d rows", len(doc.More[0].Rows))
	}
}

func TestWrapLine(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []string
	}{
		{"short", []string{"short"}},
		{"aaaa bbbb cccc", []string{"aaaa", "bbbb", "cccc"}},
		{"  aa bb cc", []string{"  aa", "  bb", "  cc"}},
		{"abcdefghij", []string{"abcde", "fghij"}},
		{"äöüäöüäöü x", []string{"äöüäö", "üäöü", "x"}},
	} {
		if got := wrapLine(c.in, 5); !slices.Equal(got, c.want) {
			t.Errorf("wrapLine(%q) = %q", c.in, got)
		}
	}
}
