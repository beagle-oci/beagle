package ui

import (
	"archive/tar"
	"context"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/layers"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

type file = ocitest.File

// pathLine is the Path line of the files view.
func pathLine(p string) string { return fmt.Sprintf("%-15s%s", "Path:", p) }

// lastCell is the last cell of a table row on screen.
func lastCell(row string) string {
	f := strings.Fields(strings.Trim(row, " │"))
	if len(f) == 0 {
		return ""
	}
	return f[len(f)-1]
}

// filesRegistry holds demo/files:v1, an image of two layers: an Alpine-like
// base and a layer that changes it. demo/files:index points at it.
func filesRegistry(t *testing.T) (*ocitest.Registry, ocispec.Descriptor) {
	t.Helper()
	r := ocitest.New()
	base := ocitest.Layer(true,
		file{Name: "bin/"},
		file{Name: "bin/busybox", Body: "\x7fELF\x00\x01", Mode: 0o755},
		file{Name: "bin/sh", Link: "/bin/busybox"},
		file{Name: "bin/su", Link: "bin/busybox", Hard: true, Mode: 0o4755},
		file{Name: "etc/"},
		file{Name: "etc/os-release", Body: "ID=alpine\n"},
		file{Name: "etc/shadow", Body: "root:*:"},
		file{Name: "lib", Link: "usr/lib"},
		file{Name: "usr/lib/libc.so", Body: "\x7fELF\x00"},
		file{Name: "tmp/", Mode: 0o1777},
		file{Name: "tmp/cache", Body: "c"},
		file{Name: "dev/null", Type: tar.TypeChar, Mode: 0o666},
		file{Name: "var/log/big.log", Body: strings.Repeat("log line\n", 40000)},
		file{Name: "var/log/huge.log", Body: strings.Repeat("x", maxOpenSize+1)},
	)
	app := ocitest.Layer(false,
		file{Name: "etc/.wh.shadow"},
		file{Name: "tmp/.wh..wh..opq"},
		file{Name: "app/"},
		file{Name: "app/config.json", Body: `{"port":8080}`},
		file{Name: "app/run", Link: "/bin/missing"},
		file{Name: "etc/os-release", Body: "ID=beagle\n"},
	)
	img := ocitest.PushImage(r, "demo/files", "v1", base, app)
	img.Platform = &ocispec.Platform{OS: "linux", Architecture: "amd64"}
	idx := ocispec.Index{MediaType: ocispec.MediaTypeImageIndex, Manifests: []ocispec.Descriptor{img}}
	idx.SchemaVersion = 2
	r.PushManifest("demo/files", "index", ocispec.MediaTypeImageIndex, idx)
	return r, img
}

func TestImageFiles(t *testing.T) {
	r, _ := filesRegistry(t)
	h := newHarness(t, r, Options{})
	h.command("open demo/files:v1")
	h.expect("manifest", "layer 2", "<f>")

	h.key("f")
	s := h.expect("root", "files(demo/files:v1)", "Path:", "/", "6 files (1.3 MiB) in 2 layers (8.4 KiB)", "LAYER")
	// Directories come first; deleted and hidden files are gone.
	if strings.Index(s, "app/") > strings.Index(s, "lib -> usr/lib") {
		t.Errorf("directories are not listed first:\n%s", s)
	}
	for _, want := range []string{"drwxr-xr-x", "0:0"} {
		if !strings.Contains(row(t, s, "app/"), want) {
			t.Errorf("app row lacks %q:\n%s", want, s)
		}
	}
	if !strings.Contains(row(t, s, "tmp/"), "drwxrwxrwt") {
		t.Errorf("sticky bit missing:\n%s", s)
	}

	h.filter("etc")
	h.key("enter")
	s = h.expect("etc", pathLine("/etc"), "os-release")
	if strings.Contains(s, "shadow") {
		t.Errorf("deleted file listed:\n%s", s)
	}
	if lastCell(row(t, s, "os-release")) != "2" {
		t.Errorf("os-release is not from layer 2:\n%s", s)
	}
	h.key("ctrl+r")
	h.expect("reload", pathLine("/etc"), "os-release")
	h.key("enter")
	h.expect("os-release", "raw(/etc/os-release)", "ID=beagle")
	h.key("esc")
	h.expect("etc-again", pathLine("/etc"))
	h.key("c")
	if h.copied != "/etc/os-release" {
		t.Errorf("copied %q", h.copied)
	}

	// esc goes up and selects the directory it came from.
	h.key("esc")
	s = h.expect("up", pathLine("/"))
	if !strings.Contains(row(t, s, "etc/"), "drwx") {
		t.Fatalf("no etc row:\n%s", s)
	}
	h.key("enter")
	h.expect("etc-selected", pathLine("/etc"))
	h.key("q")
	h.expect("up-with-q", pathLine("/"), "app/")

	// tmp is opaque in layer 2: its old content is hidden.
	h.filter("tmp")
	h.key("enter")
	h.expect("tmp", "files(demo/files:v1)[0]")
	h.key("esc")

	// Links lead to their target.
	h.filter("lib")
	h.key("enter")
	h.expect("lib", pathLine("/usr/lib"), "libc.so")
	h.key("enter")
	h.expect("binary", "/usr/lib/libc.so is binary content (5 B), not shown")
	h.key("esc", "esc")
	h.filter("bin")
	h.key("enter")
	s = h.expect("bin", "sh -> /bin/busybox", "su => /bin/busybox")
	if !strings.Contains(row(t, s, "busybox "), "-rwxr-xr-x") {
		t.Errorf("busybox mode:\n%s", s)
	}
	h.filter("su")
	h.key("enter")
	h.expect("hardlink", "/bin/busybox is binary content")
	h.key("esc", "esc")
	h.filter("app")
	h.key("enter")
	h.expect("app", "config.json", "run -> /bin/missing")
	h.filter("run")
	h.key("enter")
	h.expect("dangling", "/app/run links to /bin/missing, which is not in this image")
	h.key("esc", "esc")
	h.filter("dev")
	h.key("enter", "enter")
	h.expect("device", "/dev/null is a character device")
	h.key("esc")

	// Files too large to keep are read from their layer again.
	h.filter("var")
	h.key("enter", "enter")
	h.filter("big")
	h.key("enter")
	h.expect("big", "raw(/var/log/big.log)", "log line")
	h.key("esc", "esc")
	h.filter("huge")
	h.key("enter")
	h.expect("huge", "/var/log/huge.log is 1.0 MiB, too large to show")

	// a lists all paths, for filtering across directories.
	h.key("esc", "esc", "esc", "a")
	h.expect("flat", pathLine("all paths"), "/app/config.json", "/usr/lib/libc.so", "directories")
	h.filter("config")
	h.key("enter")
	h.expect("config", `"port": 8080`)
	h.key("esc", "esc")
	h.filter("libc")
	h.key("a")
	s = h.expect("tree-again", pathLine("/usr/lib"))
	if !strings.Contains(row(t, s, "libc.so"), "5 B") {
		t.Errorf("libc row:\n%s", s)
	}
	h.key("a")
	h.expect("flat-filtered", pathLine("all paths"), "/usr/lib/libc.so")
	h.key("esc", "esc") // clears the filter, then leaves all paths
	h.expect("flat-left", pathLine("/"))
	h.key("esc")
	h.expect("manifest-again", "manifest(demo/files:v1)")
}

func TestImageFilesOfIndex(t *testing.T) {
	r, _ := filesRegistry(t)
	h := newHarness(t, r, Options{})
	h.command("open demo/files:index")
	h.expect("index", "linux/amd64", "<f>")
	h.key("f")
	h.expect("files", "files(demo/files:index linux/amd64)", "app/")
}

func TestLayerFiles(t *testing.T) {
	r, _ := filesRegistry(t)
	h := newHarness(t, r, Options{})
	h.command("open demo/files:v1")
	h.key("down", "down", "enter")
	s := h.expect("layer", "files(demo/files:v1 layer 2)", "app/", "2 files (23 B) in layer 2")
	if strings.Contains(s, "LAYER") {
		t.Errorf("one layer has a LAYER column:\n%s", s)
	}
	h.filter("etc")
	h.key("enter")
	h.expect("deleted", "shadow (deleted)", "os-release")
	h.filter("shadow")
	h.key("enter")
	h.expect("whiteout", "This layer deletes /etc/shadow")
	h.key("esc", "esc")
	h.expect("opaque", "tmp/ (opaque)")
	h.filter("app")
	h.key("enter")
	h.filter("run")
	h.key("enter")
	h.expect("dangling", "/app/run links to /bin/missing, which is not in this layer")
}

func TestFilesErrors(t *testing.T) {
	r := ocitest.New()
	zstd := r.PushBlob("demo/odd", "application/vnd.oci.image.layer.v1.tar+zstd", []byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0})
	tampered := r.PushTampered("demo/odd", ocispec.MediaTypeImageLayerGzip, ocitest.Layer(true, file{Name: "a"}), ocitest.Layer(true, file{Name: "b"}))
	blob := r.PushBlob("demo/odd", "application/octet-stream", []byte{0, 1, 2})
	cfg := r.PushBlob("demo/odd", ocispec.MediaTypeImageConfig, []byte(`{}`))
	push := func(tag string, layers ...ocispec.Descriptor) {
		m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: layers}
		m.SchemaVersion = 2
		r.PushManifest("demo/odd", tag, ocispec.MediaTypeImageManifest, m)
	}
	push("zstd", zstd)
	push("tampered", tampered)
	push("blob", blob)
	idx := ocispec.Index{MediaType: ocispec.MediaTypeImageIndex}
	idx.SchemaVersion = 2
	r.PushManifest("demo/odd", "empty", ocispec.MediaTypeImageIndex, idx)
	h := newHarness(t, r, Options{})

	h.command("open demo/odd:zstd")
	h.key("f")
	h.expect("zstd", "layer 1: zstd-compressed layers are not supported yet")
	h.key("esc")
	h.command("open demo/odd:tampered")
	h.key("f")
	h.expect("tampered", "layer 1:", "digest")
	h.key("esc")
	h.command("open demo/odd:blob")
	h.key("f")
	h.expect("no-layers", "This manifest has no file system layers")
	h.key("down", "enter")
	h.expect("binary", "layer 1 is binary content (3 B), not shown")
	h.command("open demo/odd:empty")
	h.key("f")
	h.expect("no-platform", "Select a platform to see its files")
}

// Leaving the files view stops reading the layers.
func TestFilesViewCloses(t *testing.T) {
	r, _ := filesRegistry(t)
	h := newHarness(t, r, Options{})
	h.command("open demo/files:v1")
	h.key("f")
	v, ok := h.app.top().(*filesView)
	if !ok {
		t.Fatalf("top view is %T", h.app.top())
	}
	closed := 0
	v.cancel = func() { closed++ }
	h.key("esc")
	if closed != 1 {
		t.Fatalf("closed %d times", closed)
	}
	h.key("f")
	h.app.top().(*filesView).cancel = func() { closed++ }
	h.command("repos")
	if closed != 2 {
		t.Fatalf("closed %d times after :repos", closed)
	}
}

func TestFilesProgress(t *testing.T) {
	v := newImageFilesView("demo/files", "demo/files:v1", ocispec.Descriptor{})
	v.setSize(80, 10)
	if got := v.render(); !strings.Contains(got, "Loading manifest") {
		t.Errorf("before reading: %q", got)
	}
	v.progress = &readProgress{}
	v.progress.layer.Store(2)
	v.progress.layers.Store(3)
	v.progress.read.Store(3 << 20)
	v.progress.total.Store(10 << 20)
	if got := v.render(); !strings.Contains(got, "Reading layer 2 of 3 · 3.0 MiB of 10.0 MiB") {
		t.Errorf("progress: %q", got)
	}
	raw := newLayerFileView("demo/files", ocispec.Descriptor{Size: 2048}, 2, "etc/big")
	raw.busy = true
	raw.setSize(80, 10)
	if got := raw.render(); !strings.Contains(got, "Reading /etc/big from layer 2 (2.0 KiB)…") {
		t.Errorf("reading a file: %q", got)
	}
}

// A reload cancels the read before it, whose result is dropped.
func TestFilesStaleResults(t *testing.T) {
	v := newImageFilesView("demo/files", "demo/files:v1", ocispec.Descriptor{})
	v.gen = 2
	v.busy = true
	if cmd := v.update(nil, filesLoadedMsg{gen: 1, err: context.Canceled}); cmd != nil || v.err != nil || !v.busy {
		t.Errorf("stale files result applied: err %v, busy %v", v.err, v.busy)
	}
	raw := newLayerFileView("demo/files", ocispec.Descriptor{}, 1, "x")
	raw.gen = 2
	raw.busy = true
	if cmd := raw.update(nil, rawLoadedMsg{gen: 1, err: context.Canceled}); cmd != nil || raw.err != nil || !raw.busy {
		t.Errorf("stale raw result applied: err %v, busy %v", raw.err, raw.busy)
	}
}

func TestFilesTruncated(t *testing.T) {
	orig := maxFileEntries
	maxFileEntries = 3
	t.Cleanup(func() { maxFileEntries = orig })
	r, _ := filesRegistry(t)
	h := newHarness(t, r, Options{})
	h.command("open demo/files:v1")
	h.key("f")
	h.expect("truncated", "Only the first 3 entries are listed")
}

func TestModeString(t *testing.T) {
	for _, c := range []struct {
		e    layers.Entry
		want string
	}{
		{layers.Entry{Type: layers.File, Mode: 0o644}, "-rw-r--r--"},
		{layers.Entry{Type: layers.File, Mode: fs.ModeSetuid | 0o755}, "-rwsr-xr-x"},
		{layers.Entry{Type: layers.File, Mode: fs.ModeSetgid | 0o644}, "-rw-r-Sr--"},
		{layers.Entry{Type: layers.Dir, Mode: fs.ModeDir | fs.ModeSticky | 0o777}, "drwxrwxrwt"},
		{layers.Entry{Type: layers.Symlink, Mode: fs.ModeSymlink | 0o777}, "lrwxrwxrwx"},
		{layers.Entry{Type: layers.Other, Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666}, "crw-rw-rw-"},
		{layers.Entry{Type: layers.Other, Mode: fs.ModeDevice | 0o660}, "brw-rw----"},
		{layers.Entry{Type: layers.Other, Mode: fs.ModeNamedPipe | 0o644}, "prw-r--r--"},
		{layers.Entry{Type: layers.Other, Mode: fs.ModeSocket | 0o755}, "srwxr-xr-x"},
	} {
		if got := modeString(c.e); got != c.want {
			t.Errorf("modeString(%v) = %s, want %s", c.e.Mode, got, c.want)
		}
	}
	for m, want := range map[fs.FileMode]string{fs.ModeNamedPipe: "named pipe", fs.ModeSocket: "socket", fs.ModeDevice: "block device", 0: "special file"} {
		if got := specialKind(m); got != want {
			t.Errorf("specialKind(%v) = %s", m, got)
		}
	}
}

func TestFilesBySize(t *testing.T) {
	r, _ := filesRegistry(t)
	h := newHarness(t, r, Options{})
	h.command("open demo/files:v1")
	h.key("f")
	h.expect("root", "files(demo/files:v1)", "<o>", "sort by size")

	// Largest first: var holds the logs, directories count their files.
	h.key("o")
	s := h.expect("by-size", "Sorted by size, largest first", "sort by name")
	if strings.Index(s, "var/") > strings.Index(s, "app/") || strings.Index(s, "app/") > strings.Index(s, "lib -> usr/lib") {
		t.Errorf("not sorted by size:\n%s", s)
	}
	// All paths: the largest files of the image, directories last.
	h.key("a")
	s = h.expect("all-by-size", "/var/log/huge.log", "/var/log/big.log")
	if strings.Index(s, "/var/log/huge.log") > strings.Index(s, "/var/log/big.log") ||
		strings.Index(s, "/var/log/big.log") > strings.Index(s, "/etc/os-release") ||
		strings.Index(s, "/etc/os-release") > strings.Index(s, "/app/ ") {
		t.Errorf("files not by size, directories not last:\n%s", s)
	}

	// Size conditions in the filter, alone or with text; in all paths
	// they leave the directories out.
	h.filter(">300K")
	s = h.expect("over-300K", "/var/log/huge.log", "/var/log/big.log")
	for _, not := range []string{"/var/ ", "/app/config.json", "/bin/sh"} {
		if strings.Contains(s, not) {
			t.Errorf(">300K shows %s:\n%s", not, s)
		}
	}
	h.key("esc")
	h.filter("big >=100k <1m")
	s = h.expect("big", "/var/log/big.log")
	if strings.Contains(s, "huge.log") {
		t.Errorf("big >=100k <1m:\n%s", s)
	}
	h.key("esc")

	// In a directory the directories count with what they hold.
	h.key("a")
	h.filter(">1M")
	s = h.expect("dirs-over-1M", "var/")
	if strings.Contains(s, "app/") || strings.Contains(s, "etc/") {
		t.Errorf("directories over 1M:\n%s", s)
	}
	h.key("esc")
	h.key("o")
	h.expect("by-name", "Sorted by name", "sort by size")
}

func TestParseSizeFilter(t *testing.T) {
	for in, want := range map[string]sizeFilter{
		"":               {},
		"Foo  Bar":       {text: "foo  bar"},
		">10M":           {conds: []sizeCond{{">", 10 << 20}}},
		"lib >=1.5k .so": {text: "lib .so", conds: []sizeCond{{">=", 1536}}},
		"<2GiB =0 >1":    {conds: []sizeCond{{"<", 2 << 30}, {"=", 0}, {">", 1}}},
		">10X >":         {text: ">10x >"},
		"> 10M <.5kb":    {text: "> 10m", conds: []sizeCond{{"<", 512}}},
	} {
		got := parseSizeFilter(in)
		if got.text != want.text || fmt.Sprint(got.conds) != fmt.Sprint(want.conds) {
			t.Errorf("%q: %+v, want %+v", in, got, want)
		}
	}
	f := parseSizeFilter(">=1K <2K")
	for size, want := range map[int64]bool{1023: false, 1024: true, 2047: true, 2048: false} {
		if f.matches(size) != want {
			t.Errorf("%d: %v", size, !want)
		}
	}
}
