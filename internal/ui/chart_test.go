package ui

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"maps"
	"slices"
	"strings"
	"testing"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

const chartRepo = "charts/web"

// packChart packs files under web/ like helm package.
func packChart(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	names := slices.Sorted(maps.Keys(files))
	for _, name := range names {
		if err := tw.WriteHeader(&tar.Header{Name: "web/" + name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(files[name])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// chartRegistry holds charts/web:1.2.3, as helm push stores it with a
// provenance file, and an image tag.
func chartRegistry(t *testing.T) *ocitest.Registry {
	t.Helper()
	r := ocitest.New()
	archive := packChart(t, map[string]string{
		"Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.2.3\nappVersion: \"2.0\"\ndescription: A web server\n" +
			"dependencies:\n- name: redis\n  version: 19.x\n  repository: oci://registry.example/charts\n",
		"values.yaml":               "# -- Number of pods\nreplicaCount: 2\nimage:\n  repository: nginx\n  tag: \"\"\n",
		"README.md":                 "# web\n\nServes the web.\n",
		"templates/deployment.yaml": "kind: Deployment\nmetadata:\n  name: web\x1b]0;pwned\x07\n",
		"charts/cache-1.0.0.tgz":    string(packChart(t, map[string]string{"Chart.yaml": "name: cache\nversion: 1.0.0\n", "values.yaml": "size: 64Mi\n"})),
		"files/logo.png":            "\x89PNG\x00\x00",
	})
	cfg := r.PushBlob(chartRepo, "application/vnd.cncf.helm.config.v1+json", []byte(`{"name":"web","version":"1.2.3","apiVersion":"v2","appVersion":"2.0","description":"A web server"}`))
	layer := r.PushBlob(chartRepo, "application/vnd.cncf.helm.chart.content.v1.tar+gzip", archive)
	prov := r.PushBlob(chartRepo, "application/vnd.cncf.helm.chart.provenance.v1.prov", []byte("-----BEGIN PGP SIGNED MESSAGE-----"))
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{layer, prov}}
	m.SchemaVersion = 2
	r.PushManifest(chartRepo, "1.2.3", ocispec.MediaTypeImageManifest, m)

	img := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest,
		Config: r.PushBlob(chartRepo, ocispec.MediaTypeImageConfig, []byte(`{"architecture":"amd64","os":"linux"}`)),
		Layers: []ocispec.Descriptor{r.PushBlob(chartRepo, ocispec.MediaTypeImageLayerGzip, []byte("image"))}}
	img.SchemaVersion = 2
	r.PushManifest(chartRepo, "image", ocispec.MediaTypeImageManifest, img)
	return r
}

func TestChartView(t *testing.T) {
	r := chartRegistry(t)
	h := newHarness(t, r, Options{Repository: chartRepo})
	// The INFO column sums up the chart from its config.
	h.expect("tags", "helm-chart", "app 2.0 · A web server", "image")
	h.filter("1.2.3")
	h.expect("chart tag", "<v>", "view content")
	h.key("v")
	// The files come first.
	h.expect("files", "files(charts/web@", " files │ values │ dependencies │ README ", "Helm chart (apiVersion v2)", "Name:", "web", "App version:", "2.0",
		"Contents:", "1 template, 1 dependency", "templates/deployment.yaml", "template", "Chart.yaml", "chart",
		"<tab>", "values", "copy path", "raw Chart.yaml")
	h.key("y")
	h.expect("Chart.yaml", "raw(Chart.yaml)", "appVersion")
	h.key("esc")

	// Text files open as text, without the control sequences in them.
	h.filter("deployment")
	h.expect("deployment row", "<enter>", "view file")
	h.key("c")
	if h.copied != "templates/deployment.yaml" {
		t.Errorf("copied %q", h.copied)
	}
	h.key("enter")
	screen := h.expect("deployment.yaml", "raw(templates/deployment.yaml)", "kind: Deployment", "name: web␛]0;pwned␇")
	if strings.Contains(screen, "\x1b]0;") {
		t.Fatal("a control sequence reached the screen")
	}
	// esc goes back, a second one clears the filter.
	h.key("esc", "esc")
	// A vendored subchart opens as a chart, also with its files first.
	h.filter("cache")
	h.key("enter")
	h.expect("subchart", "files(charts/cache-1.0.0.tgz)", "Name:", "cache", "values.yaml")
	h.key("tab")
	h.expect("subchart values", "values(charts/cache-1.0.0.tgz)", "size", "64Mi")
	h.key("esc", "esc")
	// Binary files stay closed.
	h.filter("logo")
	screen = h.expect("logo row", "files/logo.png")
	if strings.Contains(screen, "view file") {
		t.Errorf("a binary file offers enter:\n%s", screen)
	}
	h.key("enter")
	h.expect("still files", "files(charts/web@")
	h.key("esc")

	h.key("tab")
	h.expect("values", "values(charts/web@", "replicaCount", "Number of pods", "image.tag", `""`, "<tab>", "dependencies",
		"copy key", "raw values.yaml")
	h.key("c")
	if h.copied != "replicaCount" {
		t.Errorf("copied %q", h.copied)
	}
	h.key("y")
	h.expect("values.yaml", "raw(values.yaml)", "# -- Number of pods")
	h.key("esc", "tab")
	h.expect("dependencies", "dependencies(charts/web@", "redis", "19.x", "oci://registry.example/charts")
	h.key("c")
	if h.copied != "oci://registry.example/charts/redis" {
		t.Errorf("copied %q", h.copied)
	}
	h.key("tab")
	h.expect("readme", "README(charts/web@", "README.MD", "Serves the web.", "<shift+tab>", "dependencies")
	h.key("tab")
	h.expect("files again", "files(charts/web@", "<tab>", "values", "<shift+tab>", "README")
	// shift+tab goes back, around the end, too.
	h.key("shift+tab")
	h.expect("back to the README", "README(charts/web@")
	h.key("shift+tab")
	h.expect("back to the dependencies", "dependencies(charts/web@")

	// The manifest view offers v for a chart, too.
	h = newHarness(t, r, Options{Repository: chartRepo, Reference: "1.2.3"})
	h.expect("manifest", "manifest(", "helm-chart", "<v>")
	h.key("v")
	h.expect("files from the manifest", "files(charts/web@", "templates/deployment.yaml")

	// An image has no content to view.
	h = newHarness(t, r, Options{Repository: chartRepo})
	h.expect("tags", "helm-chart", "image")
	h.filter("image")
	screen = h.expect("image tag", "manifest")
	if strings.Contains(screen, "view content") {
		t.Errorf("an image offers v:\n%s", screen)
	}
	h.key("v")
	h.expect("still tags", "tags(")
}

func TestChartLayerBinary(t *testing.T) {
	// y on a document without a source file shows the layer, unless it is
	// binary.
	r := ocitest.New()
	cfg := r.PushBlob(chartRepo, "application/vnd.cncf.helm.config.v1+json", []byte(`{}`))
	archive := packChart(t, map[string]string{"Chart.yaml": "name: web\nversion: 1.0.0\n"})
	layer := r.PushBlob(chartRepo, "application/tar+gzip", archive)
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{layer}}
	m.SchemaVersion = 2
	r.PushManifest(chartRepo, "old", ocispec.MediaTypeImageManifest, m)
	h := newHarness(t, r, Options{Repository: chartRepo, Reference: "old"})
	h.expect("manifest", "manifest(")
	h.key("v")
	h.expect("files", "files(charts/web@", "Helm chart (apiVersion v1)", "Chart.yaml")
	h.key("tab")
	h.expect("values", "values(charts/web@", "No values.")
	h.key("tab", "y")
	h.expect("Chart.yaml", "raw(Chart.yaml)", "name: web")
}

func TestSanitize(t *testing.T) {
	for in, want := range map[string]string{
		"plain":               "plain",
		"a\x1b[31mred\x1b[0m": "a␛[31mred␛[0m",
		"line\nbreak\r":       "line␊break␍",
		"del\x7f c1\u009b":    "del␡ c1\ufffd",
		"tab\there":           "tab␉here",
		"größe ✓":             "größe ✓",
	} {
		if got := sanitize(in, false); got != want {
			t.Errorf("sanitize(%q) = %q, want %q", in, got, want)
		}
	}
	if got := sanitize("a\nb\x1b", true); got != "a\nb␛" {
		t.Errorf("keeping newlines: %q", got)
	}
	if hasControl("ok\nok", true) || !hasControl("ok\nok", false) || hasControl("é", false) {
		t.Error("hasControl")
	}
}

func TestChartInfo(t *testing.T) {
	for cfg, want := range map[string]string{
		`{"name":"web","appVersion":"2.0","description":"A  web\nserver"}`: "app 2.0 · A web server",
		`{"name":"old","deprecated":true}`:                                 "deprecated",
		`{"name":"x"}`:                                                     "",
		`not json`:                                                         "",
	} {
		if got := chartInfo([]byte(cfg)); got != want {
			t.Errorf("chartInfo(%s) = %q", cfg, got)
		}
	}
}
