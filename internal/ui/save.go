package ui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/oci"
)

// saveRequest is something a view offers to save to a file with p: a blob,
// a manifest, a file from a layer or content beagle read already.
type saveRequest struct {
	// what names it in the prompt and the messages, e.g. "layer 3".
	what string
	// name is the file name the prompt suggests.
	name string
	// size is the number of bytes, or -1 if unknown.
	size int64
	// write writes the content to w. Content from the registry is checked
	// against its digest; write fails if it does not match.
	write func(ctx context.Context, e *env, w io.Writer) error
}

type saveAskMsg struct{ req saveRequest }

// askSave asks where to save req.
func askSave(req saveRequest) tea.Cmd {
	return func() tea.Msg { return saveAskMsg{req} }
}

// download is a save in progress.
type download struct {
	what    string
	size    int64
	written atomic.Int64
}

type savedMsg struct {
	d    *download
	path string
	n    int64
	err  error
}

// saveBytes saves content beagle read already.
func saveBytes(what, name string, data []byte) saveRequest {
	return saveRequest{what: what, name: name, size: int64(len(data)), write: func(_ context.Context, _ *env, w io.Writer) error {
		_, err := io.Copy(w, bytes.NewReader(data))
		return err
	}}
}

// saveBlob saves a blob or manifest from the registry.
func saveBlob(repo, what, name string, desc ocispec.Descriptor) saveRequest {
	return saveRequest{what: what, name: name, size: desc.Size, write: func(ctx context.Context, e *env, w io.Writer) error {
		rc, err := e.client.OpenBlob(ctx, repo, desc)
		if err != nil {
			return err
		}
		defer rc.Close()
		_, err = io.Copy(w, rc)
		return err
	}}
}

// blobFileName suggests a file name for a blob or manifest: its title
// annotation, name-version.tgz for a Helm chart with a tag, or the role, a
// short digest and an extension from the media type.
func blobFileName(repo, reference, role string, desc ocispec.Descriptor) string {
	if t := safeFileName(desc.Annotations[ocispec.AnnotationTitle]); t != "" {
		return t
	}
	if oci.ClassifyMediaType(desc.MediaType) == oci.KindHelmChart && reference != "" && !strings.Contains(reference, ":") {
		if n := safeFileName(path.Base(repo) + "-" + reference + ".tgz"); n != "" {
			return n
		}
	}
	prefix := role
	if prefix == "" {
		prefix = oci.ClassifyMediaType(desc.MediaType).String()
	}
	prefix = strings.NewReplacer(" ", "", "/", "-").Replace(prefix)
	name := prefix + "-" + desc.Digest.Encoded()
	if len(desc.Digest.Encoded()) > 12 {
		name = prefix + "-" + desc.Digest.Encoded()[:12]
	}
	return safeFileName(name + extension(desc.MediaType))
}

// extension guesses a file name extension from a media type.
func extension(mediaType string) string {
	mt := strings.ToLower(mediaType)
	switch {
	case oci.IsManifestMediaType(mediaType):
		return ".json"
	case oci.ClassifyMediaType(mediaType) == oci.KindHelmChart:
		return ".tgz"
	case strings.Contains(mt, "tar+gzip"), strings.Contains(mt, "tar.gzip"):
		return ".tar.gz"
	case strings.Contains(mt, "tar+zstd"):
		return ".tar.zst"
	case strings.HasSuffix(mt, ".tar"), strings.HasSuffix(mt, "+tar"), strings.HasSuffix(mt, "/tar"):
		return ".tar"
	case strings.HasSuffix(mt, "json"):
		return ".json"
	case strings.Contains(mt, "yaml"):
		return ".yaml"
	case strings.HasSuffix(mt, "+gzip"), strings.HasSuffix(mt, ".gzip"):
		return ".gz"
	case strings.HasPrefix(mt, "text/plain"):
		return ".txt"
	case strings.HasSuffix(mt, "wasm"):
		return ".wasm"
	}
	return ""
}

// maxFileName caps suggested file names, in bytes.
const maxFileName = 128

// safeFileName turns a name from a registry into a plain file name: the
// last path element, no control characters, no "." or "..". It returns ""
// if nothing usable is left.
func safeFileName(name string) string {
	name = path.Base(strings.ReplaceAll(name, "\\", "/"))
	name = strings.Map(func(r rune) rune {
		switch {
		case r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0, r == utf8.RuneError:
			return '_'
		case r == ':':
			return '_' // not allowed in file names on Windows and in Finder
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if len(name) > maxFileName {
		name = name[:maxFileName]
		for !utf8.ValidString(name) {
			name = name[:len(name)-1]
		}
	}
	if name == "." || name == ".." || name == "/" {
		return ""
	}
	return name
}

// saveTarget turns what the user typed into the path to write: "~" is the
// home directory, an existing directory or a trailing slash gets the
// suggested name, and nothing at all is the suggested name.
func saveTarget(input, name string) (string, error) {
	p := strings.TrimSpace(input)
	if p == "" {
		p = name
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~"+string(filepath.Separator)) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		p = filepath.Join(home, p[1:])
	}
	if strings.HasSuffix(p, "/") || strings.HasSuffix(p, string(filepath.Separator)) {
		p = filepath.Join(p, name)
	} else if fi, err := os.Stat(p); err == nil && fi.IsDir() {
		p = filepath.Join(p, name)
	}
	return filepath.Abs(p)
}

// homePath writes a path below the home directory as ~/…, so the prompt
// and the messages say where a file goes without filling the line.
func homePath(p string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	rel, err := filepath.Rel(home, p)
	switch {
	case err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)):
		return p
	case rel == ".":
		return "~"
	}
	return "~" + string(filepath.Separator) + rel
}

// suggestedPath is what the save prompt starts with: the suggested name in
// the working directory, written out so it is clear where the file goes.
func suggestedPath(name string) string {
	wd, err := os.Getwd()
	if err != nil {
		return name
	}
	return homePath(filepath.Join(wd, name))
}

// errExists is the error for a file that is there already.
var errExists = errors.New("exists, not overwritten")

// partials holds the temporary files of saves in progress, so they can be
// removed if beagle quits before they finish.
var partials sync.Map

// RemovePartialFiles removes what saves in progress have written so far.
// main calls it after the TUI ends.
func RemovePartialFiles() {
	partials.Range(func(k, _ any) bool {
		os.Remove(k.(string))
		partials.Delete(k)
		return true
	})
}

// writeNewFile writes a file that does not exist yet: write goes to a
// temporary file next to it, which becomes the file only if write succeeds.
// It never overwrites a file, not even one that appears while writing, and
// writes no permission bits beyond rw-r--r--.
func writeNewFile(target string, write func(io.Writer) error) (int64, error) {
	if _, err := os.Lstat(target); err == nil {
		return 0, fmt.Errorf("%s %w", target, errExists)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".beagle-*.part")
	if err != nil {
		return 0, err
	}
	partials.Store(tmp.Name(), true)
	defer partials.Delete(tmp.Name())
	cw := &countingWriter{w: tmp}
	err = write(cw)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), 0o644)
	}
	if err == nil {
		err = linkNew(tmp.Name(), target)
	}
	os.Remove(tmp.Name())
	if err != nil {
		return 0, err
	}
	return cw.n, nil
}

// hardLink is os.Link; tests replace it to stand for file systems without
// hard links.
var hardLink = os.Link

// linkNew makes the file at tmp also the file at target, unless target
// exists. A hard link does that atomically; file systems without hard
// links get a rename after a check.
func linkNew(tmp, target string) error {
	err := hardLink(tmp, target)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrExist):
		return fmt.Errorf("%s %w", target, errExists)
	}
	if _, serr := os.Lstat(target); serr == nil {
		return fmt.Errorf("%s %w", target, errExists)
	}
	return os.Rename(tmp, target)
}

type countingWriter struct {
	w io.Writer
	n int64
	// progress, if set, follows n for the status line.
	progress *atomic.Int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	if c.progress != nil {
		c.progress.Add(int64(n))
	}
	return n, err
}

// startSave saves the pending request to what the user typed.
func (a *App) startSave(req saveRequest, input string) tea.Cmd {
	target, err := saveTarget(input, req.name)
	if err != nil {
		return flashErr(err)
	}
	d := &download{what: req.what, size: req.size}
	a.downloads = append(a.downloads, d)
	ctx, e := a.env.ctx, a.env
	return func() tea.Msg {
		n, err := writeNewFile(target, func(w io.Writer) error {
			return req.write(ctx, e, &countingWriter{w: w, progress: &d.written})
		})
		return savedMsg{d: d, path: target, n: n, err: err}
	}
}

// saved ends a save.
func (a *App) saved(msg savedMsg) tea.Cmd {
	for i, d := range a.downloads {
		if d == msg.d {
			a.downloads = append(a.downloads[:i], a.downloads[i+1:]...)
			break
		}
	}
	if len(a.downloads) == 0 {
		a.quitArmed = false
	}
	var text string
	level := flashError
	switch p := homePath(msg.path); {
	case errors.Is(msg.err, errExists):
		text = fmt.Sprintf("Saving %s failed: %s %v", msg.d.what, p, errExists)
	case msg.err != nil:
		text = fmt.Sprintf("Saving %s failed: %v", msg.d.what, msg.err)
	default:
		text, level = fmt.Sprintf("Saved %s to %s (%s)", msg.d.what, p, humanSize(msg.n)), flashInfo
	}
	return func() tea.Msg { return flashMsg{text: text, level: level, duration: savedFlashDuration} }
}

// savingStatus sums up the saves in progress for the status line.
func (a *App) savingStatus() string {
	if len(a.downloads) == 0 {
		return ""
	}
	if len(a.downloads) > 1 {
		var n int64
		for _, d := range a.downloads {
			n += d.written.Load()
		}
		return fmt.Sprintf("saving %d files · %s", len(a.downloads), humanSize(n))
	}
	d := a.downloads[0]
	if d.size > 0 {
		return fmt.Sprintf("saving %s · %s of %s", d.what, humanSize(d.written.Load()), humanSize(d.size))
	}
	return fmt.Sprintf("saving %s · %s", d.what, humanSize(d.written.Load()))
}
