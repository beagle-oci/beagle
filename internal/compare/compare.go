// Package compare compares two manifests: their platforms, layers, image
// configs, signatures and attachments. The result is a content.Document, so
// the UI shows it like any other document, one table per aspect.
package compare

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/content"
	"github.com/beagle-oci/beagle/internal/oci"
)

// Side is one of the two manifests, with what is known about it.
type Side struct {
	// Name says how the manifest was named, e.g. "v1.0.0".
	Name     string
	Manifest *oci.Manifest
	// Config is the image config; nil for indexes and other artifacts.
	Config *ocispec.Image
	// Signatures sums up the signatures, e.g. "✓ cosign, signed by …".
	Signatures string
	// Attached lists the kinds of attached artifacts, e.g. "sbom att".
	Attached string
}

// The values of the DIFF column, which the UI colors.
const (
	Same    = "same"
	Changed = "changed"
	Added   = "added"
	Removed = "removed"
)

// Table names.
const (
	Overview  = "overview"
	Platforms = "platforms"
	Layers    = "layers"
	Config    = "config"
)

// Compare compares a (the old side) with b (the new side).
func Compare(a, b Side) *content.Document {
	doc := &content.Document{Type: "Comparison", Table: overview(a, b)}
	var summary []string
	if a.Manifest.Descriptor.Digest == b.Manifest.Descriptor.Digest {
		summary = append(summary, "identical")
	} else if n := count(doc.Table, Changed) + count(doc.Table, Added) + count(doc.Table, Removed); n > 0 {
		summary = append(summary, plural(n, "field")+" differ")
	}
	if a.Manifest.IsIndex() || b.Manifest.IsIndex() {
		t := platforms(a, b)
		doc.More = append(doc.More, t)
		summary = append(summary, changes(t, "platform"))
	}
	if !a.Manifest.IsIndex() && !b.Manifest.IsIndex() {
		t := layers(a, b)
		doc.More = append(doc.More, t)
		summary = append(summary, changes(t, "layer"))
		if a.Config != nil || b.Config != nil {
			t := config(a.Config, b.Config)
			doc.More = append(doc.More, t)
			summary = append(summary, changes(t, "config setting"))
		}
	}
	doc.Fields = []content.Field{
		{Label: "Old", Value: describe(a)},
		{Label: "New", Value: describe(b)},
		{Label: "Result", Value: strings.Join(slices.DeleteFunc(summary, func(s string) bool { return s == "" }), "; ")},
	}
	return doc
}

func describe(s Side) string {
	return fmt.Sprintf("%s (%s, %s)", s.Name, oci.ClassifyManifest(s.Manifest), short(s.Manifest.Descriptor.Digest.String()))
}

// changes counts the differences in a table, e.g. "2 layers added, 1
// removed", or "" if there are none.
func changes(t content.Table, what string) string {
	var parts []string
	for _, status := range []string{Changed, Added, Removed} {
		if n := count(t, status); n > 0 {
			if len(parts) == 0 {
				parts = append(parts, plural(n, what)+" "+status)
			} else {
				parts = append(parts, fmt.Sprintf("%d %s", n, status))
			}
		}
	}
	return strings.Join(parts, ", ")
}

func count(t content.Table, status string) int {
	n := 0
	for _, r := range t.Rows {
		if r.Severity == status {
			n++
		}
	}
	return n
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// row builds a row with the DIFF column first; Severity carries the status
// for coloring.
func row(status, copyValue string, cells ...string) content.Row {
	return content.Row{Cells: append([]string{status}, cells...), Severity: status, Copy: copyValue}
}

// diff says how a value changed from a to b; "" on both sides is no row.
func diff(a, b string) (string, bool) {
	switch {
	case a == "" && b == "":
		return "", false
	case a == b:
		return Same, true
	case a == "":
		return Added, true
	case b == "":
		return Removed, true
	}
	return Changed, true
}

func overview(a, b Side) content.Table {
	t := content.Table{Item: Overview, Columns: []content.Column{
		{Title: "DIFF", Max: 8}, {Title: "FIELD", Max: 12}, {Title: strings.ToUpper(a.Name)}, {Title: strings.ToUpper(b.Name)},
	}}
	field := func(name string, value func(Side) string) {
		va, vb := value(a), value(b)
		if status, ok := diff(va, vb); ok {
			t.Rows = append(t.Rows, row(status, cmp.Or(vb, va), name, va, vb))
		}
	}
	field("Digest", func(s Side) string { return s.Manifest.Descriptor.Digest.String() })
	// Digests are copied whole but shown short.
	d := &t.Rows[0]
	d.Cells[2], d.Cells[3] = short(d.Cells[2]), short(d.Cells[3])
	field("Kind", func(s Side) string { return oci.ClassifyManifest(s.Manifest).String() })
	field("Media type", func(s Side) string { return s.Manifest.MediaType })
	field("Artifact", func(s Side) string { return s.Manifest.EffectiveArtifactType() })
	field("Platforms", func(s Side) string { return strings.Join(platformNames(s), ", ") })
	field("Created", func(s Side) string {
		if s.Config != nil && s.Config.Created != nil {
			return timestamp(*s.Config.Created)
		}
		created := s.Manifest.Annotations[ocispec.AnnotationCreated]
		if t, err := time.Parse(time.RFC3339, created); err == nil {
			return timestamp(t)
		}
		return created
	})
	field("Layers", func(s Side) string {
		if s.Manifest.IsIndex() {
			return ""
		}
		return fmt.Sprintf("%d, %s", len(s.Manifest.Layers), size(s.Manifest.ContentSize()))
	})
	field("Signatures", func(s Side) string { return s.Signatures })
	field("Attached", func(s Side) string { return s.Attached })
	return t
}

// platformKey names an index entry by platform; attestation manifests and
// entries without a platform are left out.
func platformKey(d ocispec.Descriptor) string {
	if d.Platform == nil || d.Annotations[oci.AnnotationDockerReferenceType] == "attestation-manifest" {
		return ""
	}
	return oci.PlatformString(d.Platform)
}

// platformManifests maps the platforms of a side to their manifests: the
// entries of an index, or an image itself with the platform of its config,
// so an image compares with the same platform of an index.
func platformManifests(s Side) ([]string, map[string]string) {
	m := s.Manifest
	digests := map[string]string{}
	var names []string
	if !m.IsIndex() {
		if s.Config != nil {
			if k := oci.PlatformString(&s.Config.Platform); k != "" {
				names, digests[k] = []string{k}, m.Descriptor.Digest.String()
			}
		}
		return names, digests
	}
	for _, d := range m.Manifests {
		if k := platformKey(d); k != "" {
			names = append(names, k)
			digests[k] = d.Digest.String()
		}
	}
	return names, digests
}

func platformNames(s Side) []string {
	names, _ := platformManifests(s)
	return names
}

// Platform finds the manifest for a platform in an index.
func Platform(m *oci.Manifest, platform string) (ocispec.Descriptor, bool) {
	for _, d := range m.Manifests {
		if platformKey(d) == platform {
			return d, true
		}
	}
	return ocispec.Descriptor{}, false
}

func platforms(a, b Side) content.Table {
	t := content.Table{Item: Platforms, Columns: []content.Column{
		{Title: "DIFF", Max: 8}, {Title: "PLATFORM", Max: 24}, {Title: "OLD", Max: 20}, {Title: "NEW"},
	}}
	keys, da := platformManifests(a)
	kb, db := platformManifests(b)
	for _, k := range kb {
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		status, _ := diff(da[k], db[k])
		t.Rows = append(t.Rows, row(status, k, k, short(da[k]), short(db[k])))
	}
	return t
}

// layer is a layer with the history entry that made it.
type layer struct {
	desc      ocispec.Descriptor
	createdBy string
}

// layersOf pairs the layers with the history entries that are not empty
// layers, if the counts match.
func layersOf(s Side) []layer {
	out := make([]layer, len(s.Manifest.Layers))
	var steps []string
	if s.Config != nil {
		for _, h := range s.Config.History {
			if !h.EmptyLayer {
				steps = append(steps, createdBy(h.CreatedBy))
			}
		}
	}
	for i, d := range s.Manifest.Layers {
		out[i].desc = d
		if len(steps) == len(out) {
			out[i].createdBy = steps[i]
		}
	}
	return out
}

// createdBy shortens a history entry to the Dockerfile instruction.
func createdBy(s string) string {
	s = strings.TrimSuffix(strings.TrimSpace(s), "# buildkit")
	s = strings.TrimPrefix(s, "/bin/sh -c #(nop) ")
	s = strings.TrimPrefix(s, "|")
	for _, shell := range []string{"/bin/sh -c ", "RUN /bin/sh -c "} {
		if strings.HasPrefix(s, shell) {
			s = "RUN " + strings.TrimPrefix(s, shell)
		}
	}
	return strings.Join(strings.Fields(s), " ")
}

// layers diffs the layer lists by digest: layers in both keep their order,
// the others are added or removed (a changed layer is one of each).
func layers(a, b Side) content.Table {
	t := content.Table{Item: Layers, Columns: []content.Column{
		{Title: "DIFF", Max: 8}, {Title: "#", Max: 5}, {Title: "SIZE", Max: 10}, {Title: "DIGEST", Max: 19}, {Title: "CREATED BY"},
	}}
	la, lb := layersOf(a), layersOf(b)
	add := func(status string, pos string, l layer) {
		d := l.desc.Digest.String()
		t.Rows = append(t.Rows, row(status, d, pos, size(l.desc.Size), short(d), l.createdBy))
	}
	for _, op := range lcs(la, lb) {
		switch {
		case op.a >= 0 && op.b >= 0:
			pos := fmt.Sprint(op.b + 1)
			if op.a != op.b {
				pos = fmt.Sprintf("%d→%d", op.a+1, op.b+1)
			}
			l := lb[op.b]
			l.createdBy = cmp.Or(l.createdBy, la[op.a].createdBy)
			add(Same, pos, l)
		case op.a >= 0:
			add(Removed, fmt.Sprint(op.a+1), la[op.a])
		default:
			add(Added, fmt.Sprint(op.b+1), lb[op.b])
		}
	}
	return t
}

// op is a step of a diff: a line of a, of b, or of both.
type op struct{ a, b int }

// lcs diffs two layer lists along their longest common subsequence of
// digests, removals before additions.
func lcs(a, b []layer) []op {
	n, m := len(a), len(b)
	l := make([][]int, n+1)
	for i := range l {
		l[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i].desc.Digest == b[j].desc.Digest {
				l[i][j] = l[i+1][j+1] + 1
			} else {
				l[i][j] = max(l[i+1][j], l[i][j+1])
			}
		}
	}
	var ops []op
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i].desc.Digest == b[j].desc.Digest:
			ops = append(ops, op{i, j})
			i++
			j++
		case l[i+1][j] >= l[i][j+1]:
			ops = append(ops, op{i, -1})
			i++
		default:
			ops = append(ops, op{-1, j})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, op{i, -1})
	}
	for ; j < m; j++ {
		ops = append(ops, op{-1, j})
	}
	return ops
}

// settings flattens an image config into named settings.
func settings(c *ocispec.Image) map[string]string {
	out := map[string]string{}
	if c == nil {
		return out
	}
	set := func(k, v string) {
		if v != "" {
			out[k] = v
		}
	}
	set("platform", oci.PlatformString(&c.Platform))
	set("user", c.Config.User)
	set("workdir", c.Config.WorkingDir)
	set("entrypoint", strings.Join(c.Config.Entrypoint, " "))
	set("cmd", strings.Join(c.Config.Cmd, " "))
	set("stop signal", c.Config.StopSignal)
	for _, e := range c.Config.Env {
		k, v, _ := strings.Cut(e, "=")
		out["env "+k] = cmp.Or(v, " ")
	}
	for k, v := range c.Config.Labels {
		out["label "+k] = cmp.Or(v, " ")
	}
	for p := range c.Config.ExposedPorts {
		out["port "+p] = "exposed"
	}
	for v := range c.Config.Volumes {
		out["volume "+v] = "declared"
	}
	return out
}

// settingOrder sorts the fixed settings first, then env, labels, ports and
// volumes by name.
func settingOrder(k string) (int, string) {
	for i, prefix := range []string{"platform", "user", "workdir", "entrypoint", "cmd", "stop signal"} {
		if k == prefix {
			return i, ""
		}
	}
	for i, prefix := range []string{"env ", "label ", "port ", "volume "} {
		if strings.HasPrefix(k, prefix) {
			return 10 + i, k
		}
	}
	return 20, k
}

func config(a, b *ocispec.Image) content.Table {
	t := content.Table{Item: Config, Columns: []content.Column{
		{Title: "DIFF", Max: 8}, {Title: "SETTING", Max: 40}, {Title: "OLD"}, {Title: "NEW"},
	}}
	sa, sb := settings(a), settings(b)
	names := slices.Collect(maps.Keys(sa))
	for k := range sb {
		if _, ok := sa[k]; !ok {
			names = append(names, k)
		}
	}
	slices.SortFunc(names, func(x, y string) int {
		ix, nx := settingOrder(x)
		iy, ny := settingOrder(y)
		return cmp.Or(cmp.Compare(ix, iy), cmp.Compare(nx, ny))
	})
	for _, k := range names {
		va, vb := sa[k], sb[k]
		status, _ := diff(va, vb)
		t.Rows = append(t.Rows, row(status, strings.TrimSpace(cmp.Or(vb, va)), k, va, vb))
	}
	return t
}

// timestamp shows a time like beagle's timestamps: local, to the second.
func timestamp(t time.Time) string { return t.Local().Format("2006-01-02 15:04:05") }

// short abbreviates a digest like the rest of beagle: algorithm and 12 hex
// digits.
func short(d string) string {
	algo, hex, ok := strings.Cut(d, ":")
	if !ok || len(hex) <= 12 {
		return d
	}
	return algo + ":" + hex[:12]
}

// size renders a byte count.
func size(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
