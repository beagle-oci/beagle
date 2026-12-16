package ui

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/layers"
	"github.com/beagle-oci/beagle/internal/oci"
)

// Limits of the files view. Small files are kept while the layers are read
// and open at once; larger ones are read from their layer again when opened.
const (
	keepFileSize   = 256 << 10
	maxKeptContent = 32 << 20
	maxOpenSize    = 1 << 20
)

// maxFileEntries caps the entries read from the layers of a files view.
var maxFileEntries = 1_000_000

// isTarLayer reports whether a layer is a tar archive, plain or compressed:
// image layers, but also Helm charts and other tar artifacts. Foreign and
// non-distributable layers are usually not in the registry.
func isTarLayer(mediaType string) bool {
	mt := strings.ToLower(mediaType)
	return strings.Contains(mt, "tar") && !strings.Contains(mt, "foreign") && !strings.Contains(mt, "nondistributable")
}

// isImageLayer reports whether a layer is part of an image's file system.
func isImageLayer(mediaType string) bool {
	return isTarLayer(mediaType) && oci.ClassifyMediaType(mediaType) == oci.KindLayer
}

// filesView browses the files of one layer, or the file system of an image:
// its layers applied in order, deleted files gone.
type filesView struct {
	baseView
	repo  string
	label string
	// manifest is the image to read, if layers are not given yet.
	manifest *ocispec.Descriptor
	layers   []ocispec.Descriptor
	nums     []int // the layer numbers of layers, as in the manifest view
	merged   bool

	tree      *layers.Tree
	contents  []map[string][]byte
	truncated bool
	dir       string
	flat      bool
	bySize    bool
	list      *list[layers.Entry]
	progress  *readProgress
	cancel    context.CancelFunc
	// gen drops the result of a read that a reload cancelled.
	gen int
}

// readProgress is updated while layers are read and shown on every spinner
// tick.
type readProgress struct {
	layer, layers atomic.Int32
	read, total   atomic.Int64
}

type filesLoadedMsg struct {
	viewID int
	gen    int
	layers []ocispec.Descriptor
	nums   []int
	fs     *fileSystem
	err    error
}

// fileSystem is what the layers of a files view hold.
type fileSystem struct {
	tree      *layers.Tree
	contents  []map[string][]byte
	truncated bool
}

// newFileSystem indexes layers. One layer shows what it changes, deletions
// included; more show the image they make up.
func newFileSystem(merged bool, read []*layers.Layer) *fileSystem {
	fsys := &fileSystem{contents: make([]map[string][]byte, len(read))}
	for i, l := range read {
		fsys.contents[i] = l.Contents
		fsys.truncated = fsys.truncated || l.Truncated
	}
	entries := read[0].Entries
	if merged {
		entries = layers.Merge(read)
	}
	fsys.tree = layers.NewTree(entries)
	return fsys
}

func (m filesLoadedMsg) target() int { return m.viewID }

// newLayerFilesView shows the files of the layer with the given number.
func newLayerFilesView(repo, reference string, num int, desc ocispec.Descriptor) *filesView {
	v := &filesView{repo: repo, label: fmt.Sprintf("%s layer %d", refString(repo, reference), num), layers: []ocispec.Descriptor{desc}, nums: []int{num}}
	v.init0()
	return v
}

// newImageFilesView shows the file system of the image manifest desc.
// label names it, e.g. "demo/app:v1 linux/amd64".
func newImageFilesView(repo, label string, desc ocispec.Descriptor) *filesView {
	v := &filesView{repo: repo, label: label, manifest: &desc, merged: true}
	v.init0()
	return v
}

func (v *filesView) init0() {
	cols := []column{{title: "NAME", flex: 1}, {title: "MODE", max: 10}, {title: "OWNER", max: 11}, {title: "SIZE", max: 10, right: true}}
	if v.merged {
		cols = append(cols, column{title: "LAYER", max: 5, right: true})
	}
	v.list = newList(cols, v.row, v.style)
	v.list.match = v.match
}

// sizeOf is the size an entry sorts and filters by: that of a file, or of
// the files below a directory. With all paths listed, directories have
// none (-1): their files are listed too. Links, whiteouts and devices have
// none either.
func (v *filesView) sizeOf(e layers.Entry) int64 {
	switch {
	case e.IsDir() && v.flat:
		return -1
	case e.IsDir(), e.Type == layers.File:
		return v.tree.Size(e)
	}
	return -1
}

// match filters by text and by size conditions such as >10M (sizeFilter).
func (v *filesView) match(e layers.Entry, text, filter string) bool {
	f := parseSizeFilter(filter)
	if !strings.Contains(strings.ToLower(text), f.text) {
		return false
	}
	if len(f.conds) == 0 {
		return true
	}
	size := v.sizeOf(e)
	return size >= 0 && f.matches(size)
}

func (v *filesView) crumb() string   { return "files" }
func (v *filesView) title() string   { return "files" }
func (v *filesView) subject() string { return v.label }
func (v *filesView) count() int      { return v.list.count() }

func (v *filesView) hints() []hint {
	all := "all paths"
	if v.flat {
		all = "directories"
	}
	order := "sort by size"
	if v.bySize {
		order = "sort by name"
	}
	return []hint{{"enter", "open"}, {"a", all}, {keys.Sort.Help().Key, order}, {"c", "copy path"}, {keys.Save.Help().Key, "save"}}
}

func (v *filesView) setFilter(f string) { v.list.setFilter(f) }
func (v *filesView) filter() string     { return v.list.filter }

func (v *filesView) setSize(w, h int) {
	v.baseView.setSize(w, h)
	v.list.setSize(w, max(h-lipgloss.Height(v.summary())-1, 3))
}

func (v *filesView) close() {
	if v.cancel != nil {
		v.cancel()
	}
}

func (v *filesView) init(e *env) tea.Cmd {
	v.close()
	ctx, cancel := context.WithCancel(e.ctx)
	v.busy, v.err, v.cancel, v.progress = true, nil, cancel, &readProgress{}
	v.gen++
	id, gen, repo, manifest, descs, nums, p, merged := v.id(), v.gen, v.repo, v.manifest, v.layers, v.nums, v.progress, v.merged
	return func() tea.Msg {
		msg := filesLoadedMsg{viewID: id, gen: gen, layers: descs, nums: nums}
		if manifest != nil {
			msg.layers, msg.nums, msg.err = imageLayers(ctx, e, repo, *manifest)
			if msg.err != nil {
				return msg
			}
		}
		read, err := readLayers(ctx, e, repo, msg.layers, msg.nums, p)
		if err != nil {
			msg.err = err
			return msg
		}
		msg.fs = newFileSystem(merged, read)
		return msg
	}
}

// imageLayers fetches an image manifest and returns its file system layers
// with their numbers.
func imageLayers(ctx context.Context, e *env, repo string, desc ocispec.Descriptor) ([]ocispec.Descriptor, []int, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	m, err := e.client.FetchManifest(ctx, repo, desc)
	if err != nil {
		return nil, nil, err
	}
	if m.IsIndex() {
		return nil, nil, errors.New("this is an index; open the files of one of its manifests")
	}
	var descs []ocispec.Descriptor
	var nums []int
	for i, l := range m.Layers {
		if isImageLayer(l.MediaType) {
			descs, nums = append(descs, l), append(nums, i+1)
		}
	}
	if len(descs) == 0 {
		return nil, nil, errors.New("this manifest has no file system layers")
	}
	return descs, nums, nil
}

func readLayers(ctx context.Context, e *env, repo string, descs []ocispec.Descriptor, nums []int, p *readProgress) ([]*layers.Layer, error) {
	var total int64
	for _, d := range descs {
		total += d.Size
	}
	p.layers.Store(int32(len(descs)))
	p.total.Store(total)
	out := make([]*layers.Layer, len(descs))
	entries, kept := 0, int64(0)
	for i, d := range descs {
		p.layer.Store(int32(i + 1))
		rc, err := e.client.OpenBlob(ctx, repo, d)
		if err != nil {
			return nil, fmt.Errorf("layer %d: %w", nums[i], err)
		}
		opt := layers.Options{MaxEntries: max(maxFileEntries-entries, 1), KeepSize: keepFileSize, MaxKept: maxKeptContent - kept}
		out[i], err = layers.Read(&countingReader{r: rc, n: &p.read}, i, opt)
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("layer %d: %w", nums[i], err)
		}
		entries += len(out[i].Entries)
		for _, c := range out[i].Contents {
			kept += int64(len(c))
		}
	}
	return out, nil
}

type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

func (v *filesView) update(e *env, msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case filesLoadedMsg:
		if msg.gen != v.gen {
			return nil
		}
		v.busy = false
		if msg.err != nil {
			v.err = msg.err
			return flashErr(msg.err)
		}
		v.setLayers(msg.layers, msg.nums, msg.fs)
		if v.truncated {
			return flash(flashWarn, "Only the first %d entries are listed", maxFileEntries)
		}
	case tea.KeyMsg:
		return v.handleKey(e, msg)
	}
	return nil
}

func (v *filesView) setLayers(descs []ocispec.Descriptor, nums []int, fsys *fileSystem) {
	v.layers, v.nums = descs, nums
	v.tree, v.contents, v.truncated = fsys.tree, fsys.contents, fsys.truncated
	dir := v.dir
	if e, ok := v.tree.Get(dir); dir != "" && (!ok || !e.IsDir()) {
		dir = ""
	}
	v.show(dir, "")
}

// show lists a directory, or all paths in flat mode, and selects the entry
// at path sel if it is listed.
func (v *filesView) show(dir, sel string) {
	v.dir = dir
	var items []layers.Entry
	switch {
	case v.flat:
		items = v.tree.All()
	default:
		items = v.tree.Children(dir)
		slices.SortStableFunc(items, func(a, b layers.Entry) int {
			// Directories first, as in most file managers.
			if a.IsDir() != b.IsDir() {
				if a.IsDir() {
					return -1
				}
				return 1
			}
			return 0
		})
	}
	if v.bySize {
		// Largest first; what has no size last, by name as before.
		slices.SortStableFunc(items, func(a, b layers.Entry) int { return cmp.Compare(v.sizeOf(b), v.sizeOf(a)) })
	}
	v.list.cursor, v.list.offset = 0, 0
	v.list.setItems(items)
	if sel != "" {
		for i, idx := range v.list.visible {
			if v.list.items[idx].Path == sel {
				v.list.cursor = i
				v.list.clamp()
				break
			}
		}
	}
	v.setSize(v.width, v.height)
}

// back goes up a directory, or from all paths back to the directories.
func (v *filesView) back() bool {
	switch {
	case v.tree == nil:
		return false
	case v.flat:
		v.toggleFlat()
		return true
	case v.dir != "":
		v.list.setFilter("")
		v.show(dirOf(v.dir), v.dir)
		return true
	}
	return false
}

func (v *filesView) toggleFlat() {
	sel, _ := v.list.selected()
	v.flat = !v.flat
	dir := v.dir
	if !v.flat && sel.Path != "" {
		dir = dirOf(sel.Path)
	}
	v.show(dir, sel.Path)
}

func dirOf(p string) string {
	d := path.Dir(p)
	if d == "." || d == "/" {
		return ""
	}
	return d
}

func (v *filesView) handleKey(e *env, msg tea.KeyMsg) tea.Cmd {
	switch {
	case key.Matches(msg, keys.Reload):
		return v.init(e)
	case v.tree == nil:
		return nil
	case key.Matches(msg, keys.ToggleAll):
		v.toggleFlat()
	case key.Matches(msg, keys.Sort):
		v.bySize = !v.bySize
		sel, _ := v.list.selected()
		v.show(v.dir, sel.Path)
		if v.bySize {
			return flash(flashInfo, "Sorted by size, largest first")
		}
		return flash(flashInfo, "Sorted by name")
	case key.Matches(msg, keys.Copy):
		if sel, ok := v.list.selected(); ok {
			copyToClipboard("/" + sel.Path)
			return flash(flashInfo, "Copied /%s", sel.Path)
		}
	case key.Matches(msg, keys.Open):
		if sel, ok := v.list.selected(); ok {
			return v.open(sel)
		}
	case key.Matches(msg, keys.Save):
		if sel, ok := v.list.selected(); ok {
			return v.save(sel)
		}
	default:
		v.list.update(msg)
	}
	return nil
}

// resolve follows a link to the entry it names; the command explains a
// link that leads nowhere.
func (v *filesView) resolve(sel layers.Entry) (layers.Entry, tea.Cmd) {
	if sel.Type != layers.Symlink && sel.Type != layers.Hardlink {
		return sel, nil
	}
	t, ok := v.tree.Resolve(sel.Path)
	if !ok {
		where := "in this image"
		if !v.merged {
			where = "in this layer"
		}
		return t, flash(flashWarn, "/%s links to %s, which is not %s", sel.Path, sel.Link, where)
	}
	return t, nil
}

func (v *filesView) open(sel layers.Entry) tea.Cmd {
	target, cmd := v.resolve(sel)
	if cmd != nil {
		return cmd
	}
	switch target.Type {
	case layers.Dir, layers.OpaqueDir:
		v.flat = false
		v.list.setFilter("")
		v.show(target.Path, "")
		return nil
	case layers.Whiteout:
		return flash(flashInfo, "This layer deletes /%s", target.Path)
	case layers.Other:
		return flash(flashWarn, "/%s is a %s", target.Path, specialKind(target.Mode))
	}
	name := "/" + target.Path
	if data, ok := v.contents[target.Layer][target.Path]; ok {
		if isBinary(data) {
			return flash(flashWarn, "%s is binary content (%s), not shown", name, humanSize(target.Size))
		}
		return push(newRawTextView(name, data))
	}
	if target.Size > maxOpenSize {
		return flash(flashWarn, "%s is %s, too large to show", name, humanSize(target.Size))
	}
	return push(newLayerFileView(v.repo, v.layers[target.Layer], v.nums[target.Layer], target.Path))
}

// save offers the selected file to save, read from its layer again unless
// beagle kept it.
func (v *filesView) save(sel layers.Entry) tea.Cmd {
	target, cmd := v.resolve(sel)
	switch {
	case cmd != nil:
		return cmd
	case target.IsDir():
		return flash(flashWarn, "Only files can be saved, /%s is a directory", target.Path)
	case target.Type == layers.Whiteout:
		return flash(flashInfo, "This layer deletes /%s", target.Path)
	case target.Type != layers.File:
		return flash(flashWarn, "/%s is a %s, not a file", target.Path, specialKind(target.Mode))
	}
	what, name := "/"+target.Path, cmp.Or(safeFileName(path.Base(target.Path)), "file")
	if data, ok := v.contents[target.Layer][target.Path]; ok {
		return askSave(saveBytes(what, name, data))
	}
	repo, desc, file := v.repo, v.layers[target.Layer], target.Path
	return askSave(saveRequest{what: what, name: name, size: target.Size, write: func(ctx context.Context, e *env, w io.Writer) error {
		rc, err := e.client.OpenBlob(ctx, repo, desc)
		if err != nil {
			return err
		}
		defer rc.Close()
		_, err = layers.Extract(rc, file, w)
		return err
	}})
}

// newLayerFileView reads a file from its layer again: the layer is read up
// to the file, however large it is.
func newLayerFileView(repo string, desc ocispec.Descriptor, num int, name string) *rawView {
	return &rawView{
		name:     "raw",
		label:    "/" + name,
		filename: safeFileName(path.Base(name)),
		long:     true,
		waiting:  fmt.Sprintf("Reading /%s from layer %d (%s)…", name, num, humanSize(desc.Size)),
		load: func(ctx context.Context, e *env) ([]byte, error) {
			rc, err := e.client.OpenBlob(ctx, repo, desc)
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return layers.Find(rc, name, maxOpenSize)
		},
	}
}

// isBinary reports whether data is no text worth showing.
func isBinary(data []byte) bool {
	return !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0
}

func specialKind(m fs.FileMode) string {
	switch {
	case m&fs.ModeCharDevice != 0:
		return "character device"
	case m&fs.ModeDevice != 0:
		return "block device"
	case m&fs.ModeNamedPipe != 0:
		return "named pipe"
	case m&fs.ModeSocket != 0:
		return "socket"
	}
	return "special file"
}

func (v *filesView) row(e layers.Entry) []string {
	name := e.Name()
	if v.flat {
		name = "/" + e.Path
	}
	size := humanSize(v.tree.Size(e))
	switch e.Type {
	case layers.Dir:
		name += "/"
	case layers.OpaqueDir:
		name += "/ (opaque)"
	case layers.Symlink:
		name += " -> " + e.Link
		size = ""
	case layers.Hardlink:
		name += " => /" + e.Link
		size = ""
	case layers.Whiteout:
		name += " (deleted)"
		size = ""
	case layers.Other:
		size = ""
	}
	r := []string{name, modeString(e), fmt.Sprintf("%d:%d", e.UID, e.GID), size}
	if e.Type == layers.Whiteout {
		r[1], r[2] = "", ""
	}
	if v.merged {
		r = append(r, fmt.Sprint(v.nums[e.Layer]))
	}
	return r
}

func (v *filesView) style(e layers.Entry) lipgloss.Style {
	switch {
	case e.Type == layers.Whiteout:
		return styleMuted
	case e.Mode&(fs.ModeSetuid|fs.ModeSetgid) != 0 && !e.IsDir():
		return styleWarn
	case e.IsDir():
		return lipgloss.NewStyle().Foreground(lipgloss.Color("75"))
	case e.Type == layers.Symlink || e.Type == layers.Hardlink:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("81"))
	case e.Type == layers.Other:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("221"))
	case e.Mode&0o111 != 0:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("114"))
	}
	return styleRow
}

// modeString renders a mode as ls does, e.g. "drwxr-xr-x" or "-rwsr-xr-x".
func modeString(e layers.Entry) string {
	t := byte('-')
	switch {
	case e.IsDir():
		t = 'd'
	case e.Type == layers.Symlink:
		t = 'l'
	case e.Mode&fs.ModeCharDevice != 0:
		t = 'c'
	case e.Mode&fs.ModeDevice != 0:
		t = 'b'
	case e.Mode&fs.ModeNamedPipe != 0:
		t = 'p'
	case e.Mode&fs.ModeSocket != 0:
		t = 's'
	}
	b := []byte(e.Mode.Perm().String())
	b[0] = t
	special := func(i int, bit fs.FileMode, set, unset byte) {
		if e.Mode&bit == 0 {
			return
		}
		if b[i] == 'x' {
			b[i] = set
		} else {
			b[i] = unset
		}
	}
	special(3, fs.ModeSetuid, 's', 'S')
	special(6, fs.ModeSetgid, 's', 'S')
	special(9, fs.ModeSticky, 't', 'T')
	return string(b)
}

func (v *filesView) summary() string {
	if v.tree == nil {
		return ""
	}
	where := "/" + v.dir
	if v.flat {
		where = "all paths"
	}
	var size int64
	for _, d := range v.layers {
		size += d.Size
	}
	layerCount := fmt.Sprintf("layer %d", v.nums[0])
	if v.merged {
		layerCount = fmt.Sprintf("%d layers", len(v.layers))
	}
	files := "1 file"
	if n := v.tree.Files(); n != 1 {
		files = fmt.Sprintf("%d files", n)
	}
	total := v.tree.Size(layers.Entry{Type: layers.Dir})
	content := fmt.Sprintf("%s (%s) in %s (%s)", files, humanSize(total), layerCount, humanSize(size))
	return renderSummary([]summaryField{{label: "Path", value: where}, {label: "Content", value: content}}, v.width)
}

func (v *filesView) render() string {
	switch {
	case v.err != nil && v.tree == nil:
		return centered(v.width, v.height, styleError.Render(v.err.Error()))
	case v.tree == nil:
		return centered(v.width, v.height, styleMuted.Render(v.progressText()))
	}
	return v.summary() + "\n\n" + v.list.view()
}

func (v *filesView) progressText() string {
	p := v.progress
	if p == nil || p.layer.Load() == 0 {
		return "Loading manifest…"
	}
	return fmt.Sprintf("Reading layer %d of %d · %s of %s…", p.layer.Load(), p.layers.Load(),
		humanSize(p.read.Load()), humanSize(p.total.Load()))
}
