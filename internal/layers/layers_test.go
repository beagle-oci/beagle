package layers

import (
	"archive/tar"
	"bytes"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

type file = ocitest.File

func read(t *testing.T, index int, opt Options, files ...file) *Layer {
	t.Helper()
	l, err := Read(bytes.NewReader(ocitest.Layer(index%2 == 0, files...)), index, opt)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func paths(entries []Entry) string {
	var out []string
	for _, e := range entries {
		s := e.Path
		if e.IsDir() {
			s += "/"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func TestRead(t *testing.T) {
	keep := Options{KeepSize: 5, MaxKept: 8}
	l := read(t, 0, keep,
		file{Name: "./"},
		file{Name: "./etc/"},
		file{Name: "./etc/hostname", Body: "box"},
		file{Name: "/etc/motd", Body: "hello"},
		file{Name: "etc/large", Body: "too large"},
		file{Name: "bin/sh", Link: "busybox"},
		file{Name: "bin/ash", Link: "bin/busybox", Hard: true},
		file{Name: "bin/busybox", Body: "elf", Mode: 0o755},
		file{Name: "dev/null", Type: tar.TypeChar},
		file{Name: "var/.wh.cache"},
		file{Name: "tmp/.wh..wh..opq"},
		file{Name: "root/.wh..wh..opq"},
		file{Name: "root/x", Body: "x"},
	)
	if got, want := paths(l.Entries), "bin/ash bin/busybox bin/sh dev/null etc/ etc/hostname etc/large etc/motd root/ root/x tmp/ var/cache"; got != want {
		t.Fatalf("paths:\n got %s\nwant %s", got, want)
	}
	byPath := map[string]Entry{}
	for _, e := range l.Entries {
		byPath[e.Path] = e
	}
	for p, want := range map[string]Type{"bin/sh": Symlink, "bin/ash": Hardlink, "dev/null": Other, "var/cache": Whiteout, "tmp": OpaqueDir, "etc": Dir, "etc/motd": File} {
		if got := byPath[p].Type; got != want {
			t.Errorf("%s: type %v, want %v", p, got, want)
		}
	}
	if e := byPath["bin/ash"]; e.Link != "bin/busybox" {
		t.Errorf("hard link target %q", e.Link)
	}
	if e := byPath["bin/busybox"]; e.Mode.Perm() != 0o755 || e.Size != 3 {
		t.Errorf("busybox: mode %v size %d", e.Mode, e.Size)
	}
	// Small files are kept until the budget is spent.
	if string(l.Contents["etc/hostname"]) != "box" || string(l.Contents["etc/motd"]) != "hello" {
		t.Errorf("kept %q", l.Contents)
	}
	if _, ok := l.Contents["etc/large"]; ok {
		t.Error("kept a file larger than KeepSize")
	}
	if _, ok := l.Contents["root/x"]; ok {
		t.Error("kept more than MaxKept")
	}
}

func TestReadLimitsEntries(t *testing.T) {
	l := read(t, 1, Options{MaxEntries: 2}, file{Name: "a"}, file{Name: "b"}, file{Name: "c"})
	if !l.Truncated || paths(l.Entries) != "a b" {
		t.Fatalf("truncated %v, entries %s", l.Truncated, paths(l.Entries))
	}
}

func TestReadErrors(t *testing.T) {
	zstd := []byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0}
	if _, err := Read(bytes.NewReader(zstd), 0, Options{}); !errors.Is(err, ErrZstd) {
		t.Errorf("zstd: %v", err)
	}
	if _, err := Find(bytes.NewReader(zstd), "x", 10); !errors.Is(err, ErrZstd) {
		t.Errorf("find in zstd: %v", err)
	}
	if _, err := Read(strings.NewReader(strings.Repeat("not a tar archive ", 40)), 3, Options{}); err == nil {
		t.Errorf("garbage: %v", err)
	}
	if _, err := Read(bytes.NewReader([]byte{0x1f, 0x8b, 1}), 0, Options{}); err == nil {
		t.Error("broken gzip read without error")
	}
}

func TestFind(t *testing.T) {
	blob := ocitest.Layer(true, file{Name: "./etc/"}, file{Name: "./etc/os-release", Body: "ID=alpine"}, file{Name: "big", Body: "0123456789"})
	data, err := Find(bytes.NewReader(blob), "etc/os-release", 100)
	if err != nil || string(data) != "ID=alpine" {
		t.Fatalf("find: %q %v", data, err)
	}
	if _, err := Find(bytes.NewReader(blob), "/missing", 100); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
	if _, err := Find(bytes.NewReader(blob), "etc", 100); !errors.Is(err, ErrNotFound) {
		t.Errorf("a directory is no file: %v", err)
	}
	if _, err := Find(bytes.NewReader(blob), "big", 5); err == nil || !strings.Contains(err.Error(), "more than 5") {
		t.Errorf("limit: %v", err)
	}
}

func TestExtract(t *testing.T) {
	blob := ocitest.Layer(true, file{Name: "./bin/"}, file{Name: "./bin/tool", Body: "0123456789", Mode: 0o755})
	var buf bytes.Buffer
	n, err := Extract(bytes.NewReader(blob), "/bin/tool", &buf)
	if err != nil || n != 10 || buf.String() != "0123456789" {
		t.Fatalf("extract: %d %q %v", n, buf.String(), err)
	}
	if _, err := Extract(bytes.NewReader(blob), "bin/nope", &buf); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
	if _, err := Extract(bytes.NewReader(blob[:len(blob)/2]), "bin/tool", &buf); err == nil {
		t.Error("cut blob: no error")
	}
	if _, err := Extract(bytes.NewReader(blob), "bin/tool", failingWriter{}); err == nil {
		t.Error("failing writer: no error")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestMerge(t *testing.T) {
	base := read(t, 0, Options{},
		file{Name: "etc/"}, file{Name: "etc/passwd", Body: "root"}, file{Name: "etc/shadow", Body: "x"},
		file{Name: "var/cache/apk/"}, file{Name: "var/cache/apk/index", Body: "i"},
		file{Name: "tmp/"}, file{Name: "tmp/a", Body: "a"}, file{Name: "tmp/sub/b", Body: "b"},
		file{Name: "opt/tool"}, file{Name: "srv/data/x", Body: "x"},
	)
	top := read(t, 1, Options{},
		file{Name: "etc/.wh.shadow"},          // deletes a file
		file{Name: "var/cache/.wh.apk"},       // deletes a directory and its content
		file{Name: "tmp/.wh..wh..opq"},        // hides tmp's old content
		file{Name: "tmp/new", Body: "n"},      // and adds new content
		file{Name: "etc/passwd", Body: "new"}, // replaces a file
		file{Name: "opt/tool/"},               // a directory replaces a file
		file{Name: "srv/data", Body: "file"},  // a file replaces a directory
		file{Name: "home/user/.profile", Body: "p"},
	)
	got := NewTree(Merge([]*Layer{base, top})).All()
	want := "etc/ etc/passwd home/ home/user/ home/user/.profile opt/ opt/tool/ srv/ srv/data tmp/ tmp/new var/ var/cache/"
	if paths(got) != want {
		t.Fatalf("merged:\n got %s\nwant %s", paths(got), want)
	}
	for _, e := range got {
		switch e.Path {
		case "etc/passwd", "tmp/new", "srv/data":
			if e.Layer != 1 {
				t.Errorf("%s from layer %d", e.Path, e.Layer)
			}
		case "etc", "tmp":
			if e.Layer != 0 || e.Type != Dir {
				t.Errorf("%s: layer %d type %v", e.Path, e.Layer, e.Type)
			}
		}
	}
	// Directories only in paths come from the lowest layer below them.
	tree := NewTree([]Entry{{Path: "etc/b/c", Layer: 2}, {Path: "etc/a", Layer: 1}, {Path: "etc/b/d", Layer: 0}})
	for p, want := range map[string]int{"etc": 0, "etc/b": 0} {
		if e, _ := tree.Get(p); e.Layer != want {
			t.Errorf("%s from layer %d, want %d", p, e.Layer, want)
		}
	}
	// An opaque directory without a directory below it is a plain directory.
	got = Merge([]*Layer{read(t, 0, Options{}, file{Name: "new/.wh..wh..opq"})})
	if len(got) != 1 || got[0].Type != Dir || got[0].Path != "new" {
		t.Errorf("opaque only: %+v", got)
	}
}

func TestTree(t *testing.T) {
	l := read(t, 0, Options{},
		file{Name: "usr/bin/env", Body: "0123"},
		file{Name: "usr/lib/libc.so", Body: "01"},
		file{Name: "usr/lib64", Link: "lib"},
		file{Name: "lib", Link: "/usr/lib"},
		file{Name: "bin/sh", Link: "../usr/bin/env"},
		file{Name: "bin/hard", Link: "usr/bin/env", Hard: true},
		file{Name: "loop", Link: "loop"},
		file{Name: "dangling", Link: "/nowhere"},
	)
	tree := NewTree(Merge([]*Layer{l}))
	if got := paths(tree.Children("")); got != "bin/ dangling lib loop usr/" {
		t.Errorf("root: %s", got)
	}
	if got := paths(tree.Children("usr")); got != "usr/bin/ usr/lib/ usr/lib64" {
		t.Errorf("usr: %s", got)
	}
	usr, _ := tree.Get("usr")
	if usr.Mode&fs.ModeDir == 0 || tree.Size(usr) != 6 || tree.Files() != 2 {
		t.Errorf("usr: mode %v, size %d, files %d", usr.Mode, tree.Size(usr), tree.Files())
	}
	if len(tree.All()) != 12 {
		t.Errorf("all: %s", paths(tree.All()))
	}
	for p, want := range map[string]string{
		"bin/sh": "usr/bin/env", "bin/hard": "usr/bin/env", "lib": "usr/lib",
		"lib/libc.so": "usr/lib/libc.so", "usr/lib64/libc.so": "usr/lib/libc.so", "usr/lib64/../bin/env": "usr/bin/env",
	} {
		if e, ok := tree.Resolve(p); !ok || e.Path != want {
			t.Errorf("resolve %s: %q %v, want %s", p, e.Path, ok, want)
		}
	}
	for _, p := range []string{"loop", "dangling", "missing", "lib/missing"} {
		if e, ok := tree.Resolve(p); ok {
			t.Errorf("resolve %s: %q", p, e.Path)
		}
	}
}
