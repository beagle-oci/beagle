package compare

import (
	"strings"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/content"
	"github.com/beagle-oci/beagle/internal/oci"
)

func blob(name string, size int64) ocispec.Descriptor {
	return ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayerGzip, Digest: digest.FromString(name), Size: size}
}

func image(name string, layers ...ocispec.Descriptor) *oci.Manifest {
	return &oci.Manifest{
		Descriptor: ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromString(name)},
		MediaType:  ocispec.MediaTypeImageManifest,
		Config:     &ocispec.Descriptor{MediaType: ocispec.MediaTypeImageConfig, Digest: digest.FromString(name + "-config"), Size: 100},
		Layers:     layers,
	}
}

func cells(t content.Table) []string {
	var out []string
	for _, r := range t.Rows {
		out = append(out, strings.Join(r.Cells, "|"))
	}
	return out
}

func table(t *testing.T, doc *content.Document, item string) content.Table {
	t.Helper()
	for _, tb := range doc.Tables() {
		if tb.Item == item {
			return tb
		}
	}
	t.Fatalf("no %s table in %v", item, doc.Tables())
	return content.Table{}
}

func expectRows(t *testing.T, tb content.Table, want []string) {
	t.Helper()
	got := cells(tb)
	if len(got) != len(want) {
		t.Fatalf("%s: %d rows, want %d:\n%s", tb.Item, len(got), len(want), strings.Join(got, "\n"))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s row %d:\n got  %s\n want %s", tb.Item, i, got[i], want[i])
		}
	}
}

// utc pins the local time zone for the timestamps in tables.
func utc(t *testing.T) {
	local := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = local })
}

func TestImages(t *testing.T) {
	utc(t)
	created := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	l1, l2, l2b, l3, l4 := blob("base", 3<<20), blob("deps", 2048), blob("deps2", 4096), blob("app", 512), blob("extra", 10)
	oldCfg := &ocispec.Image{
		Created:  &created,
		Platform: ocispec.Platform{OS: "linux", Architecture: "amd64"},
		Config: ocispec.ImageConfig{
			User: "app", Entrypoint: []string{"/app"}, Cmd: []string{"serve"},
			Env:          []string{"PATH=/usr/bin", "FOO=1", "EMPTY="},
			Labels:       map[string]string{"org.opencontainers.image.version": "0.9.0"},
			ExposedPorts: map[string]struct{}{"8080/tcp": {}},
		},
		History: []ocispec.History{
			{CreatedBy: "/bin/sh -c #(nop) ADD file:abc in / "},
			{CreatedBy: "/bin/sh -c #(nop)  CMD [\"sh\"]", EmptyLayer: true},
			{CreatedBy: "RUN /bin/sh -c apk add --no-cache ca-certificates # buildkit"},
			{CreatedBy: "COPY app /app # buildkit"},
		},
	}
	newCfg := &ocispec.Image{
		Platform: ocispec.Platform{OS: "linux", Architecture: "amd64"},
		Config: ocispec.ImageConfig{
			Entrypoint: []string{"/app"}, Cmd: []string{"serve", "--fast"},
			Env:          []string{"PATH=/usr/bin", "FOO=2", "BAR=x", "EMPTY="},
			Labels:       map[string]string{"org.opencontainers.image.version": "1.0.0", "maintainer": "me"},
			ExposedPorts: map[string]struct{}{"8080/tcp": {}, "9090/tcp": {}},
			Volumes:      map[string]struct{}{"/data": {}},
		},
		History: []ocispec.History{{CreatedBy: "/bin/sh -c apk add curl"}}, // does not match the layers
	}
	a := Side{Name: "v0.9.0", Manifest: image("old", l1, l2, l3), Config: oldCfg, Signatures: "✗ cosign", Attached: "att vex"}
	b := Side{Name: "v1.0.0", Manifest: image("new", l1, l2b, l3, l4), Config: newCfg, Signatures: "✓ cosign", Attached: "att vex"}
	doc := Compare(a, b)

	if doc.Type != "Comparison" || doc.Item != Overview || len(doc.More) != 2 {
		t.Fatalf("%q %q %d", doc.Type, doc.Item, len(doc.More))
	}
	oldD, newD := a.Manifest.Descriptor.Digest.String(), b.Manifest.Descriptor.Digest.String()
	expectRows(t, doc.Table, []string{
		"changed|Digest|" + short(oldD) + "|" + short(newD),
		"same|Kind|image|image",
		"same|Media type|" + ocispec.MediaTypeImageManifest + "|" + ocispec.MediaTypeImageManifest,
		"same|Platforms|linux/amd64|linux/amd64",
		"removed|Created|2026-11-01 10:00:00|",
		"changed|Layers|3, 3.0 MiB|4, 3.0 MiB",
		"changed|Signatures|✗ cosign|✓ cosign",
		"same|Attached|att vex|att vex",
	})
	if doc.Rows[0].Copy != newD || doc.Columns[2].Title != "V0.9.0" || doc.Columns[3].Title != "V1.0.0" {
		t.Errorf("digest copy %q, columns %v", doc.Rows[0].Copy, doc.Columns)
	}

	expectRows(t, table(t, doc, Layers), []string{
		"same|1|3.0 MiB|" + short(l1.Digest.String()) + "|ADD file:abc in /",
		"removed|2|2.0 KiB|" + short(l2.Digest.String()) + "|RUN apk add --no-cache ca-certificates",
		"added|2|4.0 KiB|" + short(l2b.Digest.String()) + "|",
		"same|3|512 B|" + short(l3.Digest.String()) + "|COPY app /app",
		"added|4|10 B|" + short(l4.Digest.String()) + "|",
	})
	expectRows(t, table(t, doc, Config), []string{
		"same|platform|linux/amd64|linux/amd64",
		"removed|user|app|",
		"same|entrypoint|/app|/app",
		"changed|cmd|serve|serve --fast",
		"added|env BAR||x",
		"same|env EMPTY| | ",
		"changed|env FOO|1|2",
		"same|env PATH|/usr/bin|/usr/bin",
		"added|label maintainer||me",
		"changed|label org.opencontainers.image.version|0.9.0|1.0.0",
		"same|port 8080/tcp|exposed|exposed",
		"added|port 9090/tcp||exposed",
		"added|volume /data||declared",
	})
	if got := fieldValue(doc, "Result"); got != "4 fields differ; 2 layers added, 1 removed; 3 config settings changed, 4 added, 1 removed" {
		t.Errorf("result %q", got)
	}
	if got := fieldValue(doc, "Old"); got != "v0.9.0 (image, "+short(oldD)+")" {
		t.Errorf("old %q", got)
	}
	if row := table(t, doc, Config).Rows[4]; row.Copy != "x" || row.Severity != Added {
		t.Errorf("copy %q severity %q", row.Copy, row.Severity)
	}

	// Moved layers keep both positions.
	moved := Compare(Side{Name: "a", Manifest: image("a", l1, l2)}, Side{Name: "b", Manifest: image("b", l4, l1, l2)})
	expectRows(t, table(t, moved, Layers), []string{
		"added|1|10 B|" + short(l4.Digest.String()) + "|",
		"same|1→2|3.0 MiB|" + short(l1.Digest.String()) + "|",
		"same|2→3|2.0 KiB|" + short(l2.Digest.String()) + "|",
	})
	if len(moved.More) != 1 {
		t.Error("no config table without configs")
	}

	// Layers removed at the end; a config on one side only.
	shrunk := Compare(Side{Name: "a", Manifest: image("a", l1, l2), Config: oldCfg}, Side{Name: "b", Manifest: image("b", l1)})
	if rows := cells(table(t, shrunk, Layers)); len(rows) != 2 || !strings.HasPrefix(rows[1], "removed|2|") {
		t.Errorf("layers %q", rows)
	}
	for _, r := range table(t, shrunk, Config).Rows {
		if r.Severity != Removed {
			t.Errorf("config row %q", r.Cells)
		}
	}
}

func fieldValue(doc *content.Document, label string) string {
	for _, f := range doc.Fields {
		if f.Label == label {
			return f.Value
		}
	}
	return ""
}

func index(name string, entries ...ocispec.Descriptor) *oci.Manifest {
	return &oci.Manifest{
		Descriptor: ocispec.Descriptor{MediaType: ocispec.MediaTypeImageIndex, Digest: digest.FromString(name)},
		MediaType:  ocispec.MediaTypeImageIndex,
		Manifests:  entries,
	}
}

func platform(os, arch, variant, name string) ocispec.Descriptor {
	return ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromString(name),
		Platform: &ocispec.Platform{OS: os, Architecture: arch, Variant: variant},
	}
}

func TestIndexes(t *testing.T) {
	utc(t)
	att := platform("unknown", "unknown", "", "att")
	att.Annotations = map[string]string{oci.AnnotationDockerReferenceType: "attestation-manifest"}
	amd := platform("linux", "amd64", "", "amd")
	a := index("old", amd, platform("linux", "arm64", "v8", "arm-old"), platform("linux", "s390x", "", "s390x"), att)
	b := index("new", amd, platform("linux", "arm64", "v8", "arm-new"), platform("linux", "riscv64", "", "riscv"))
	a.Annotations = map[string]string{ocispec.AnnotationCreated: "2026-11-01T10:00:00Z"}
	doc := Compare(Side{Name: "v1", Manifest: a, Signatures: "unsigned"}, Side{Name: "v2", Manifest: b, Signatures: "unsigned"})
	if len(doc.More) != 1 || doc.More[0].Item != Platforms {
		t.Fatalf("tables %v", doc.Tables())
	}
	sh := func(name string) string { return short(digest.FromString(name).String()) }
	expectRows(t, doc.More[0], []string{
		"same|linux/amd64|" + sh("amd") + "|" + sh("amd"),
		"changed|linux/arm64/v8|" + sh("arm-old") + "|" + sh("arm-new"),
		"removed|linux/s390x|" + sh("s390x") + "|",
		"added|linux/riscv64||" + sh("riscv"),
	})
	if r := doc.More[0].Rows[1]; r.Copy != "linux/arm64/v8" {
		t.Errorf("copy %q", r.Copy)
	}
	if d, ok := Platform(b, "linux/riscv64"); !ok || d.Digest != digest.FromString("riscv") {
		t.Error("Platform")
	}
	if _, ok := Platform(a, "unknown/unknown"); ok {
		t.Error("attestation manifests are no platform")
	}
	ov := cells(doc.Table)
	if !strings.Contains(strings.Join(ov, "\n"), "changed|Platforms|linux/amd64, linux/arm64/v8, linux/s390x|linux/amd64, linux/arm64/v8, linux/riscv64") ||
		!strings.Contains(strings.Join(ov, "\n"), "removed|Created|2026-11-01 10:00:00|") {
		t.Errorf("overview:\n%s", strings.Join(ov, "\n"))
	}
	if got := fieldValue(doc, "Result"); got != "3 fields differ; 1 platform changed, 1 added, 1 removed" {
		t.Errorf("result %q", got)
	}

	// The same index twice.
	same := Compare(Side{Name: "v1", Manifest: a}, Side{Name: "latest", Manifest: a})
	if got := fieldValue(same, "Result"); got != "identical" {
		t.Errorf("identical: %q", got)
	}
	// An image counts as its platform; an image without config as none.
	img := image("img", blob("x", 1))
	mixed := Compare(Side{Name: "img", Manifest: img, Config: &ocispec.Image{Platform: ocispec.Platform{OS: "linux", Architecture: "amd64"}}},
		Side{Name: "v1", Manifest: a})
	if len(mixed.More) != 1 || mixed.More[0].Item != Platforms {
		t.Fatalf("mixed %+v", mixed.More)
	}
	expectRows(t, mixed.More[0], []string{
		"changed|linux/amd64|" + short(img.Descriptor.Digest.String()) + "|" + sh("amd"),
		"added|linux/arm64/v8||" + sh("arm-old"),
		"added|linux/s390x||" + sh("s390x"),
	})
	bare := Compare(Side{Name: "img", Manifest: img}, Side{Name: "v1", Manifest: a})
	if rows := bare.More[0].Rows; len(rows) != 3 || rows[0].Severity != Added {
		t.Errorf("an image without config: %q", cells(bare.More[0]))
	}
}

func TestHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"/bin/sh -c #(nop)  ENV PATH=/usr/bin":     "ENV PATH=/usr/bin",
		"/bin/sh -c apk add curl":                  "RUN apk add curl",
		"|1 VERSION=1.2 /bin/sh -c make":           "1 VERSION=1.2 /bin/sh -c make",
		"RUN /bin/sh -c go build ./... # buildkit": "RUN go build ./...",
		"  WORKDIR   /app  ":                       "WORKDIR /app",
	} {
		if got := createdBy(in); got != want {
			t.Errorf("createdBy(%q) = %q, want %q", in, got, want)
		}
	}
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1536: "1.5 KiB", 5 << 30: "5.0 GiB"} {
		if got := size(n); got != want {
			t.Errorf("size(%d) = %q", n, got)
		}
	}
	if short("sha256:0123456789abcdef") != "sha256:0123456789ab" || short("x") != "x" || short("") != "" {
		t.Error("short")
	}
	if plural(1, "layer") != "1 layer" || plural(2, "layer") != "2 layers" {
		t.Error("plural")
	}
}
