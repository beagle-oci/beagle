package ui

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/content"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

// inTempDir runs the test in an empty directory, where saves land, which
// is also the home directory: paths below it show as ~/….
func inTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	return dir
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSaveFromManifest(t *testing.T) {
	dir := inTempDir(t)
	r, _ := filesRegistry(t)
	h := newHarness(t, r, Options{})
	h.command("open demo/files:v1")
	s := h.expect("manifest", "<p/P>", "save / OCI layout")
	if !strings.Contains(s, "layer 1") {
		t.Fatalf("no layers:\n%s", s)
	}

	h.key("down", "p")
	s = h.expect("prompt", "save layer 1 (", ") to: ~/layer1-")
	name := strings.Fields(s[strings.Index(s, "to: ~/layer1-")+6:])[0]
	if !strings.HasSuffix(name, ".tar.gz") {
		t.Fatalf("suggested %q", name)
	}
	h.key("enter")
	h.expect("saved", "Saved layer 1 to ~/"+name+" (")
	data := readFile(t, name)
	// The suggested name holds the start of the digest.
	if got := digest.FromString(data).Encoded()[:12]; !strings.Contains(name, got) {
		t.Errorf("content of %s has digest %s", name, got)
	}
	if fi, _ := os.Stat(name); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode())
	}

	// A file is never overwritten.
	h.key("p", "enter")
	h.expect("exists", "Saving layer 1 failed: ~/"+name+" exists, not overwritten")

	// A directory gets the suggested name; esc cancels.
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	h.key("down", "p", "ctrl+u")
	h.typeText(sub)
	h.key("enter")
	if entries, _ := os.ReadDir(sub); len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "layer2-") {
		t.Errorf("saved into the directory: %v", entries)
	}
	h.key("p", "esc")
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("esc saved anyway: %v", entries)
	}
	h.key("p", "ctrl+u")
	h.typeText(filepath.Join(dir, "missing", "x"))
	h.key("enter")
	h.expect("no such directory", "Saving layer 2 failed: open ~/missing/.beagle-")

	// The raw manifest saves as JSON.
	h.key("y")
	h.expect("raw", "raw(demo/files:v1)", "<p>")
	h.key("p")
	s = h.expect("raw prompt", "save demo/files:v1 (", "to: ~/manifest-")
	h.key("enter")
	name = strings.Fields(s[strings.Index(s, "to: ~/manifest-")+6:])[0]
	if data := readFile(t, name); !strings.Contains(data, `"layers"`) || !strings.Contains(name, digest.FromString(data).Encoded()[:12]) {
		t.Errorf("manifest %s: %s", name, data)
	}
}

func TestSaveFromFiles(t *testing.T) {
	inTempDir(t)
	r, _ := filesRegistry(t)
	h := newHarness(t, r, Options{})
	h.command("open demo/files:v1")
	h.key("f")
	h.expect("files", "<p>", "save")

	// A small file beagle kept, and a larger one read from its layer again.
	h.filter("etc")
	h.key("enter", "p")
	h.expect("prompt", "save /etc/os-release (10 B) to: ~/os-release")
	h.key("enter")
	h.expect("saved", "Saved /etc/os-release to ~/os-release (10 B)")
	if got := readFile(t, "os-release"); got != "ID=beagle\n" {
		t.Errorf("os-release: %q", got)
	}
	h.key("esc")
	h.filter("var")
	h.key("enter", "enter")
	h.filter("big")
	h.key("p", "enter")
	if got := readFile(t, "big.log"); got != strings.Repeat("log line\n", 40000) {
		t.Errorf("big.log: %d bytes", len(got))
	}

	// Links save their target, other entries do not save.
	h.key("esc", "esc", "esc")
	h.filter("bin")
	h.key("enter")
	h.filter("su")
	h.key("p")
	h.expect("hard link", "save /bin/busybox (6 B) to: ~/busybox")
	h.key("esc", "esc", "esc")
	h.filter("app")
	h.key("p")
	h.expect("directory", "Only files can be saved, /app is a directory")
	h.key("enter")
	h.filter("run")
	h.key("p")
	h.expect("dangling", "/app/run links to /bin/missing, which is not in this image")
	h.key("esc", "esc")
	h.filter("dev")
	h.key("enter", "p")
	h.expect("device", "/dev/null is a character device, not a file")
}

func TestSaveDeletedFile(t *testing.T) {
	inTempDir(t)
	r, _ := filesRegistry(t)
	h := newHarness(t, r, Options{})
	h.command("open demo/files:v1")
	h.key("down", "down", "enter")
	h.filter("etc")
	h.key("enter")
	h.filter("shadow")
	h.key("p")
	h.expect("whiteout", "This layer deletes /etc/shadow")
}

func TestSaveFromDocuments(t *testing.T) {
	dir := inTempDir(t)
	r := chartRegistry(t)
	h := newHarness(t, r, Options{Repository: chartRepo, Reference: "1.2.3"})
	h.expect("manifest", "layer 1")
	// A chart saves as name-version.tgz, like helm pull does.
	h.key("down", "p")
	h.expect("chart", "to: ~/web-1.2.3.tgz")
	h.key("enter")
	if _, err := os.Stat(filepath.Join(dir, "web-1.2.3.tgz")); err != nil {
		t.Fatal(err)
	}

	h.key("v")
	h.filter("deployment")
	h.key("p", "enter")
	if got := readFile(t, "deployment.yaml"); !strings.HasPrefix(got, "kind: Deployment") {
		t.Errorf("deployment.yaml: %q", got)
	}
	// The raw view of a file suggests its name.
	h.key("enter", "p")
	h.expect("raw file", "save templates/deployment.yaml (", "to: ~/deployment.yaml")
	h.key("esc", "esc")
	h.key("esc", "tab", "p")
	h.expect("values", "save values.yaml (")
	h.key("enter")
	if got := readFile(t, "values.yaml"); !strings.Contains(got, "replicaCount: 2") {
		t.Errorf("values.yaml: %q", got)
	}
}

func TestSaveDocumentLayer(t *testing.T) {
	r := contentRegistry(t) // reads testdata before the test leaves its directory
	inTempDir(t)
	h := newHarness(t, r, Options{Repository: contentRepo, Reference: "v1"})
	h.expect("manifest", "manifest(")
	openReferrer(h, "spdx")
	h.key("v")
	h.expect("sbom", "packages(")
	h.key("p")
	h.expect("prompt", "save SBOM (SPDX 2.3) (", "to: ~/sbom-")
	h.key("enter")
	h.expect("saved", "Saved SBOM (SPDX 2.3) to ")

	// A comparison is no file.
	v := newTableView(contentRepo, "compare", "x")
	v.setDocuments(singleDocument(&content.Document{Type: "Comparison", Table: content.Table{Item: "differences"}}), 0)
	if msg := v.save()(); msg.(flashMsg).text != "There is no file behind this view to save" {
		t.Errorf("comparison: %v", msg)
	}
}

func TestQuitWhileSaving(t *testing.T) {
	r, _ := filesRegistry(t)
	h := newHarness(t, r, Options{})
	d := &download{what: "layer 1", size: 2048}
	d.written.Store(1024)
	h.app.downloads = append(h.app.downloads, d)
	h.process(h.app.startSpinner())
	h.expect("status", "saving layer 1 · 1.0 KiB of 2.0 KiB")
	q := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")}
	cmd, quit := h.app.handleKey(q)
	if quit {
		t.Fatal("the first q quit while saving")
	}
	h.process(cmd)
	h.expect("warned", "Saving is in progress: q again quits and cancels it")
	if _, quit := h.app.handleKey(q); !quit {
		t.Error("the second q did not quit")
	}

	h.app.quitArmed = false
	h.command("q")
	h.expect("command", ":q again quits and cancels it, :q! quits at once")
	h.app.downloads = append(h.app.downloads, &download{what: "x"})
	h.expect("two", "saving 2 files · 1.0 KiB")
	h.app.downloads = h.app.downloads[:1]
	h.app.downloads[0].size = 0
	h.expect("unknown size", "saving layer 1 · 1.0 KiB")

	// The result stays longer than other messages.
	msg := h.app.saved(savedMsg{d: d, path: "/data/layer.tar.gz", n: 2048})().(flashMsg)
	if msg.duration != savedFlashDuration || msg.text != "Saved layer 1 to /data/layer.tar.gz (2.0 KiB)" {
		t.Errorf("saved: %+v", msg)
	}
}

func TestSafeFileName(t *testing.T) {
	for in, want := range map[string]string{
		"app.tar.gz":            "app.tar.gz",
		"../../etc/passwd":      "passwd",
		"/abs/name":             "name",
		`C:\Windows\evil.exe`:   "evil.exe",
		"..":                    "",
		".":                     "",
		"":                      "",
		"a\x1b[31mb":            "a_[31mb",
		"report:2026.json":      "report_2026.json",
		"  spaced  ":            "spaced",
		strings.Repeat("ä", 80): strings.Repeat("ä", 64),
	} {
		if got := safeFileName(in); got != want {
			t.Errorf("safeFileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBlobFileName(t *testing.T) {
	d := digest.FromString("x")
	hex := d.Encoded()[:12]
	for _, c := range []struct {
		repo, ref, role string
		desc            ocispec.Descriptor
		want            string
	}{
		{"a/b", "v1", "layer 1", ocispec.Descriptor{Digest: d, MediaType: ocispec.MediaTypeImageLayerGzip, Annotations: map[string]string{ocispec.AnnotationTitle: "../tool"}}, "tool"},
		{"charts/web", "1.2.3", "layer 1", ocispec.Descriptor{Digest: d, MediaType: "application/vnd.cncf.helm.chart.content.v1.tar+gzip"}, "web-1.2.3.tgz"},
		{"charts/web", "sha256:abc", "layer 1", ocispec.Descriptor{Digest: d, MediaType: "application/vnd.cncf.helm.chart.content.v1.tar+gzip"}, "layer1-" + hex + ".tgz"},
		{"a/b", "", "linux/amd64", ocispec.Descriptor{Digest: d, MediaType: ocispec.MediaTypeImageManifest}, "linux-amd64-" + hex + ".json"},
		{"a/b", "", "", ocispec.Descriptor{Digest: d, MediaType: "application/spdx+json"}, "sbom-" + hex + ".json"},
		{"a/b", "", "config", ocispec.Descriptor{Digest: "sha256:ab", MediaType: "application/octet-stream"}, "config-ab"},
	} {
		if got := blobFileName(c.repo, c.ref, c.role, c.desc); got != c.want {
			t.Errorf("blobFileName(%s) = %q, want %q", c.desc.MediaType, got, c.want)
		}
	}
	for mt, want := range map[string]string{
		ocispec.MediaTypeImageLayer:                         ".tar",
		"application/vnd.oci.image.layer.v1.tar+zstd":       ".tar.zst",
		"application/vnd.docker.image.rootfs.diff.tar.gzip": ".tar.gz",
		"application/x-yaml":                                ".yaml",
		"application/vnd.example+gzip":                      ".gz",
		"text/plain; charset=utf-8":                         ".txt",
		"application/vnd.wasm.content.layer.v1+wasm":        ".wasm",
		"application/octet-stream":                          "",
	} {
		if got := extension(mt); got != want {
			t.Errorf("extension(%s) = %q, want %q", mt, got, want)
		}
	}
}

func TestSaveTarget(t *testing.T) {
	dir := inTempDir(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	for in, want := range map[string]string{
		"":             filepath.Join(dir, "x.json"),
		"  ":           filepath.Join(dir, "x.json"),
		"y.json":       filepath.Join(dir, "y.json"),
		".":            filepath.Join(dir, "x.json"),
		"new/":         filepath.Join(dir, "new", "x.json"),
		"~":            filepath.Join(home, "x.json"),
		"~/a/b":        filepath.Join(home, "a", "b"),
		dir + "/z.txt": filepath.Join(dir, "z.txt"),
	} {
		if got, err := saveTarget(in, "x.json"); err != nil || got != want {
			t.Errorf("saveTarget(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
}

func TestHomePath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for in, want := range map[string]string{
		home:                               "~",
		filepath.Join(home, "a.json"):      "~/a.json",
		filepath.Join(home, "Downloads/c"): "~/Downloads/c",
		home + "x/d":                       home + "x/d",
		"/elsewhere/e":                     "/elsewhere/e",
	} {
		if got := homePath(in); got != want {
			t.Errorf("homePath(%q) = %q, want %q", in, got, want)
		}
	}
	// The prompt names the working directory, so the file's place is clear.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	if got := suggestedPath("x.tar.gz"); got != filepath.Join(dir, "x.tar.gz") {
		t.Errorf("suggestedPath outside home: %q", got)
	}
	t.Chdir(home)
	if got := suggestedPath("x.tar.gz"); got != "~/x.tar.gz" {
		t.Errorf("suggestedPath in home: %q", got)
	}
}

func TestWriteNewFile(t *testing.T) {
	dir := inTempDir(t)
	write := func(s string) func(io.Writer) error {
		return func(w io.Writer) error { _, err := io.WriteString(w, s); return err }
	}
	n, err := writeNewFile(filepath.Join(dir, "a"), write("hello"))
	if err != nil || n != 5 || readFile(t, "a") != "hello" {
		t.Fatalf("write: %d %v", n, err)
	}
	if _, err := writeNewFile(filepath.Join(dir, "a"), write("other")); err == nil || readFile(t, "a") != "hello" {
		t.Errorf("overwrote: %v", err)
	}
	// A failing write leaves nothing behind.
	if _, err := writeNewFile(filepath.Join(dir, "b"), func(w io.Writer) error {
		if _, err := io.WriteString(w, "half"); err != nil {
			return err
		}
		return errors.New("digest mismatch")
	}); err == nil || err.Error() != "digest mismatch" {
		t.Errorf("failing write: %v", err)
	}
	// Nor does a file that appears while writing get overwritten.
	if _, err := writeNewFile(filepath.Join(dir, "c"), func(w io.Writer) error {
		return os.WriteFile(filepath.Join(dir, "c"), []byte("theirs"), 0o644)
	}); err == nil || !strings.Contains(err.Error(), "exists, not overwritten") || readFile(t, "c") != "theirs" {
		t.Errorf("race: %v", err)
	}
	// Quitting removes what a save in progress wrote.
	if _, err := writeNewFile(filepath.Join(dir, "d"), func(w io.Writer) error {
		RemovePartialFiles()
		return nil
	}); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("removed while writing: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, " ") != "a c" {
		t.Errorf("left behind: %v", names)
	}
	if _, err := writeNewFile(filepath.Join(dir, "missing", "e"), write("x")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing directory: %v", err)
	}

	// Without hard links (exFAT, some network shares) a rename does it.
	orig := hardLink
	hardLink = func(string, string) error { return &os.LinkError{Op: "link", Err: errors.ErrUnsupported} }
	t.Cleanup(func() { hardLink = orig })
	if _, err := writeNewFile(filepath.Join(dir, "f"), write("renamed")); err != nil || readFile(t, "f") != "renamed" {
		t.Errorf("rename: %v", err)
	}
	if _, err := writeNewFile(filepath.Join(dir, "g"), func(w io.Writer) error {
		return os.WriteFile(filepath.Join(dir, "g"), []byte("theirs"), 0o644)
	}); err == nil || readFile(t, "g") != "theirs" {
		t.Errorf("rename race: %v", err)
	}
}

func TestSaveLayout(t *testing.T) {
	dir := inTempDir(t)
	r := ocitest.New()
	f := ocitest.Seed(r)
	r.Tag(f.Repo, "gone", digest.Digest("sha256:"+strings.Repeat("0", 64)))
	h := newHarness(t, r, Options{Repository: f.Repo})
	h.filter("v1.0.0")
	h.key("P")
	h.expect("prompt", "save demo/app:v1.0.0 as an OCI layout to: ~/app-v1.0.0")
	h.key("enter")
	h.expect("saved", "Saved demo/app:v1.0.0 as an OCI layout to ~/app-v1.0.0 (with 6 attachments, ")
	for _, d := range []ocispec.Descriptor{f.Index, f.ARM64, f.Notation, f.CosignSig} {
		if _, err := os.Stat(filepath.Join(dir, "app-v1.0.0", "blobs", "sha256", d.Digest.Encoded())); err != nil {
			t.Errorf("%s missing: %v", d.Digest, err)
		}
	}

	// A layout can be added to; another directory gets the layout inside.
	h.key("P", "ctrl+u")
	h.typeText("~/app-v1.0.0")
	h.key("enter")
	h.expect("added", "Saved demo/app:v1.0.0 as an OCI layout to ~/app-v1.0.0 (")
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	h.key("P", "ctrl+u")
	h.typeText(dir)
	h.key("enter")
	if _, err := os.Stat(filepath.Join(dir, "app-v1.0.0", "index.json")); err != nil {
		t.Fatal(err)
	}

	// A failed save leaves no directory behind.
	h.key("esc")
	h.filter("gone")
	h.key("P", "enter")
	h.expect("failed", "Saving demo/app:gone as an OCI layout failed: ")
	if _, err := os.Stat(filepath.Join(dir, "app-gone")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("app-gone left behind: %v", err)
	}
	// Files are not taken for layouts.
	h.key("esc")
	h.filter("v1.0.0")
	h.key("P", "ctrl+u")
	h.typeText("notes.txt")
	h.key("enter")
	h.expect("file", "Saving demo/app:v1.0.0 as an OCI layout failed: ~/notes.txt exists and is no directory")

	// From a manifest, a digest makes the name.
	h.command("open demo/app@" + f.ARM64.Digest.String())
	h.key("P")
	h.expect("digest", "to: ~/app-sha256-"+f.ARM64.Digest.Encoded()[:12])
}

func TestRemovePartialDirs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "layout")
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o755); err != nil {
		t.Fatal(err)
	}
	partialDirs.Store(dir, true)
	RemovePartialFiles()
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("left behind: %v", err)
	}
}

func TestLayoutTarget(t *testing.T) {
	dir := inTempDir(t)
	for _, d := range []string{"empty", "full", "layout"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string]string{"full/x": "", "layout/oci-layout": `{"imageLayoutVersion":"1.0.0"}`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for in, want := range map[string]string{
		"":         filepath.Join(dir, "app-v1"),
		"new":      filepath.Join(dir, "new"),
		"empty":    filepath.Join(dir, "empty"),
		"empty/":   filepath.Join(dir, "empty", "app-v1"),
		"full":     filepath.Join(dir, "full", "app-v1"),
		"~/layout": filepath.Join(dir, "layout"),
	} {
		if got, err := layoutTarget(in, "app-v1"); err != nil || got != want {
			t.Errorf("layoutTarget(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
}
