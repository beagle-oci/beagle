// Package layers reads the file systems of image layers: the tar archives,
// plain or gzip-compressed, of an image's layers, and the file system of the
// whole image that results from applying them in order.
package layers

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
)

// ErrZstd is returned for zstd-compressed layers, which beagle cannot read
// yet.
var ErrZstd = errors.New("zstd-compressed layers are not supported yet")

// ErrNotFound is returned by Find if the layer has no such file.
var ErrNotFound = errors.New("not in this layer")

// Entry is a file, directory, link or deletion in a layer.
type Entry struct {
	// Path is the clean path without a leading slash, e.g. "usr/bin/env".
	Path    string
	Type    Type
	Mode    fs.FileMode
	Size    int64
	ModTime time.Time
	UID     int
	GID     int
	// Link is the target of a symlink or hard link.
	Link string
	// Layer is the index of the layer the entry comes from.
	Layer int
}

// Type says what an entry is.
type Type int

// Entry types. A whiteout deletes a path of the layers below; an opaque
// directory hides what the layers below hold in it.
const (
	File Type = iota
	Dir
	Symlink
	Hardlink
	Other // devices, FIFOs
	Whiteout
	OpaqueDir
)

func (t Type) String() string {
	switch t {
	case File:
		return "file"
	case Dir:
		return "dir"
	case Symlink:
		return "symlink"
	case Hardlink:
		return "hardlink"
	case Whiteout:
		return "deleted"
	case OpaqueDir:
		return "dir (opaque)"
	}
	return "special"
}

// IsDir reports whether the entry is a directory.
func (e Entry) IsDir() bool { return e.Type == Dir || e.Type == OpaqueDir }

// Name is the last element of the path.
func (e Entry) Name() string { return path.Base(e.Path) }

// Options limit what Read keeps.
type Options struct {
	// MaxEntries caps the entries kept; more set Layer.Truncated. 0 means
	// 500000.
	MaxEntries int
	// KeepSize is the largest file whose content Read keeps, MaxKept the
	// total of kept content. Kept content opens without reading the layer
	// again.
	KeepSize int64
	MaxKept  int64
}

// Layer is the content of one layer.
type Layer struct {
	Entries []Entry
	// Contents holds the content of small files by path.
	Contents map[string][]byte
	// Truncated is set if the layer had more entries than Options allowed.
	Truncated bool
}

const (
	whiteoutPrefix = ".wh."
	opaqueMarker   = ".wh..wh..opq"
)

// open returns the tar stream of a layer blob, decompressing gzip.
func open(r io.Reader) (*tar.Reader, error) {
	br := bufio.NewReader(r)
	magic, _ := br.Peek(4)
	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		return tar.NewReader(zr), nil
	case bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return nil, ErrZstd
	}
	return tar.NewReader(br), nil
}

// clean turns a tar name into an entry path: no "./" or "/" in front, no
// trailing slash. The root itself is "".
func clean(name string) string {
	p := path.Clean("/" + name)
	return strings.TrimPrefix(p, "/")
}

// Read lists the entries of a layer, the index-th of its image. r is the
// layer blob; Read reads it to the end, so a verifying reader sees all of it.
// Errors do not name the layer; the caller knows it best.
func Read(r io.Reader, index int, opt Options) (*Layer, error) {
	tr, err := open(r)
	if err != nil {
		return nil, err
	}
	maxEntries := opt.MaxEntries
	if maxEntries <= 0 {
		maxEntries = 500000
	}
	l := &Layer{Contents: map[string][]byte{}}
	var kept int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		e, ok := entry(h, index)
		if !ok {
			continue
		}
		if len(l.Entries) >= maxEntries {
			l.Truncated = true
			continue
		}
		l.Entries = append(l.Entries, e)
		if e.Type == File && e.Size <= opt.KeepSize && kept+e.Size <= opt.MaxKept {
			data, err := io.ReadAll(io.LimitReader(tr, e.Size))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", e.Path, err)
			}
			l.Contents[e.Path] = data
			kept += int64(len(data))
		}
	}
	// Drain what follows the archive (padding), for digest verification.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return nil, err
	}
	// Stable: of two entries for one path, the later one counts.
	slices.SortStableFunc(l.Entries, func(a, b Entry) int { return strings.Compare(a.Path, b.Path) })
	return l, nil
}

// entry converts a tar header; ok is false for the root and for headers
// that are no file system entries (PAX global headers).
func entry(h *tar.Header, index int) (Entry, bool) {
	p := clean(h.Name)
	if p == "" {
		return Entry{}, false
	}
	e := Entry{
		Path: p, Mode: h.FileInfo().Mode(), Size: h.Size, ModTime: h.ModTime,
		UID: h.Uid, GID: h.Gid, Layer: index,
	}
	dir, base := path.Split(p)
	switch {
	case base == opaqueMarker:
		e.Path, e.Type, e.Size = strings.TrimSuffix(dir, "/"), OpaqueDir, 0
		if e.Path == "" {
			return Entry{}, false
		}
		e.Mode = fs.ModeDir | 0o755
	case strings.HasPrefix(base, whiteoutPrefix):
		e.Path, e.Type, e.Size = dir+strings.TrimPrefix(base, whiteoutPrefix), Whiteout, 0
	default:
		switch h.Typeflag {
		case tar.TypeReg: // the reader turns the old TypeRegA into TypeReg
			e.Type = File
		case tar.TypeDir:
			e.Type, e.Size = Dir, 0
		case tar.TypeSymlink:
			e.Type, e.Link = Symlink, h.Linkname
		case tar.TypeLink:
			e.Type, e.Link, e.Size = Hardlink, clean(h.Linkname), 0
		case tar.TypeXGlobalHeader:
			return Entry{}, false
		default:
			e.Type, e.Size = Other, 0
		}
	}
	return e, true
}

// Find reads the content of a regular file in a layer blob, up to max
// bytes. It reads the blob to the end, so a verifying reader sees all of it.
func Find(r io.Reader, name string, max int64) ([]byte, error) {
	var data []byte
	err := withFile(r, name, func(size int64, content io.Reader) error {
		if size > max {
			return fmt.Errorf("%s is %d bytes, more than %d", clean(name), size, max)
		}
		var err error
		data, err = io.ReadAll(io.LimitReader(content, size))
		return err
	})
	return data, err
}

// Extract copies a regular file of a layer blob to w and returns its size.
// It reads the blob to the end, so a verifying reader sees all of it: w
// gets the content before the blob's digest is checked, and an error
// afterwards means it must not be used.
func Extract(r io.Reader, name string, w io.Writer) (int64, error) {
	var n int64
	err := withFile(r, name, func(size int64, content io.Reader) error {
		var err error
		n, err = io.Copy(w, io.LimitReader(content, size))
		return err
	})
	return n, err
}

// withFile calls fn with the first regular file at name in a layer blob and
// reads the blob to its end.
func withFile(r io.Reader, name string, fn func(size int64, content io.Reader) error) error {
	tr, err := open(r)
	if err != nil {
		return err
	}
	name = clean(name)
	found := false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if found || clean(h.Name) != name || h.Typeflag != tar.TypeReg {
			continue
		}
		found = true
		if err := fn(h.Size, tr); err != nil {
			return err
		}
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	return nil
}

// Merge applies layers in order, as a container runtime does: a whiteout
// deletes a path and everything under it from the layers below, an opaque
// directory hides what they hold in it, and a later entry replaces an
// earlier one. The result is sorted by path and holds no whiteouts.
func Merge(layers []*Layer) []Entry {
	fsys := map[string]Entry{}
	children := map[string]map[string]bool{}
	var remove func(p string)
	remove = func(p string) {
		for c := range children[p] {
			remove(c)
		}
		delete(children, p)
		delete(fsys, p)
		if parent := children[dirOf(p)]; parent != nil {
			delete(parent, p)
		}
	}
	for _, l := range layers {
		for _, e := range l.Entries {
			switch e.Type {
			case Whiteout:
				remove(e.Path)
			case OpaqueDir:
				for c := range children[e.Path] {
					remove(c)
				}
			}
		}
		for _, e := range l.Entries {
			switch e.Type {
			case Whiteout:
				// The directory of a deleted path stays.
				e.Path, e.Type, e.Mode = dirOf(e.Path), Dir, fs.ModeDir|0o755
				if _, ok := fsys[e.Path]; ok || e.Path == "" {
					continue
				}
			case OpaqueDir:
				if _, ok := fsys[e.Path]; ok {
					continue // the directory stays as it was
				}
				e.Type = Dir
			}
			if !e.IsDir() && len(children[e.Path]) > 0 {
				remove(e.Path) // a file replaces a directory and its content
			}
			fsys[e.Path] = e
			for p := e.Path; p != ""; p = dirOf(p) {
				parent := dirOf(p)
				if children[parent] == nil {
					children[parent] = map[string]bool{}
				}
				children[parent][p] = true
			}
		}
	}
	out := make([]Entry, 0, len(fsys))
	for _, e := range fsys {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Path, b.Path) })
	return out
}

func dirOf(p string) string {
	d := path.Dir(p)
	if d == "." {
		return ""
	}
	return d
}

// Tree indexes entries by directory, adding directories that only appear in
// paths. Sizes add up the regular files below each directory.
type Tree struct {
	byPath   map[string]Entry
	children map[string][]string
	sizes    map[string]int64
	files    int
}

// NewTree indexes entries.
func NewTree(entries []Entry) *Tree {
	t := &Tree{byPath: map[string]Entry{}, children: map[string][]string{}, sizes: map[string]int64{}}
	for _, e := range entries {
		t.byPath[e.Path] = e
	}
	// Directories that only appear in paths come from the lowest layer
	// with something in them.
	implicit := map[string]bool{}
	for _, e := range entries {
		for p := dirOf(e.Path); p != ""; p = dirOf(p) {
			d, ok := t.byPath[p]
			switch {
			case !ok:
				t.byPath[p] = Entry{Path: p, Type: Dir, Mode: fs.ModeDir | 0o755, Layer: e.Layer}
				implicit[p] = true
			case implicit[p] && e.Layer < d.Layer:
				d.Layer = e.Layer
				t.byPath[p] = d
			}
		}
	}
	for p, e := range t.byPath {
		t.children[dirOf(p)] = append(t.children[dirOf(p)], p)
		if e.Type == File {
			t.files++
			for d := dirOf(p); ; d = dirOf(d) {
				t.sizes[d] += e.Size
				if d == "" {
					break
				}
			}
		}
	}
	for _, c := range t.children {
		slices.Sort(c)
	}
	return t
}

// Get returns the entry at a path.
func (t *Tree) Get(p string) (Entry, bool) {
	e, ok := t.byPath[p]
	return e, ok
}

// Children lists the entries in a directory ("" is the root), by name.
func (t *Tree) Children(dir string) []Entry {
	var out []Entry
	for _, p := range t.children[dir] {
		out = append(out, t.byPath[p])
	}
	return out
}

// All lists every entry, by path.
func (t *Tree) All() []Entry {
	out := make([]Entry, 0, len(t.byPath))
	for _, e := range t.byPath {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// Size is the size of a file, or of the files below a directory.
func (t *Tree) Size(e Entry) int64 {
	if e.IsDir() {
		return t.sizes[e.Path]
	}
	return e.Size
}

// Files counts the regular files.
func (t *Tree) Files() int { return t.files }

// Resolve follows the symlinks and hard links in p, also those of the
// directories on the way, to the entry it names; ok is false if something on
// the way is missing or the links loop.
func (t *Tree) Resolve(p string) (Entry, bool) {
	queue := strings.Split(p, "/")
	resolved := ""
	for hops := 0; len(queue) > 0; {
		c := queue[0]
		queue = queue[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			resolved = dirOf(resolved)
			continue
		}
		next := path.Join(resolved, c)
		e, ok := t.byPath[next]
		if !ok {
			return Entry{}, false
		}
		var target string
		switch e.Type {
		case Symlink:
			target = e.Link
			if strings.HasPrefix(target, "/") {
				resolved = ""
			}
		case Hardlink:
			target, resolved = e.Link, ""
		default:
			resolved = next
			continue
		}
		if hops++; hops > 40 {
			return Entry{}, false
		}
		queue = append(strings.Split(target, "/"), queue...)
	}
	e, ok := t.byPath[resolved]
	return e, ok
}
