package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/beagle-oci/beagle/internal/oci"
)

// Output formats.
const (
	FormatTable = "table"
	FormatJSON  = "json"
)

// WriteJSON prints v as indented JSON.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// column is a table column; it is left out if no row has a value for it.
type column[T any] struct {
	title    string
	value    func(T) string
	optional bool
}

// writeTable prints rows as aligned columns.
func writeTable[T any](w io.Writer, cols []column[T], rows []T) error {
	var shown []column[T]
	for _, c := range cols {
		if !c.optional || slices.ContainsFunc(rows, func(r T) bool { return c.value(r) != "" }) {
			shown = append(shown, c)
		}
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	cells := make([]string, len(shown))
	for i, c := range shown {
		cells[i] = c.title
	}
	fmt.Fprintln(tw, strings.Join(cells, "\t"))
	for _, r := range rows {
		for i, c := range shown {
			cells[i] = cmp.Or(clean(c.value(r)), "-")
		}
		fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	return tw.Flush()
}

// WriteRepositories prints repositories as a table.
func WriteRepositories(w io.Writer, repos []Repository) error {
	return writeTable(w, []column[Repository]{
		{title: "REPOSITORY", value: func(r Repository) string { return r.Name }},
		{title: "VISIBILITY", value: func(r Repository) string { return r.Visibility }, optional: true},
		{title: "ARTIFACTS", value: func(r Repository) string { return count(r.Artifacts) }, optional: true},
		{title: "PULLS", value: func(r Repository) string { return count(r.Pulls) }, optional: true},
		{title: "STARS", value: func(r Repository) string { return count(int64(r.Stars)) }, optional: true},
		{title: "UPDATED", value: func(r Repository) string { return timestamp(r.Updated) }, optional: true},
		{title: "SOURCE", value: func(r Repository) string { return r.Source }, optional: true},
		{title: "DESCRIPTION", value: func(r Repository) string { return r.Description }, optional: true},
	}, repos)
}

// WriteTags prints tags as a table.
func WriteTags(w io.Writer, tags []Tag) error {
	return writeTable(w, []column[Tag]{
		{title: "TAG", value: func(t Tag) string { return t.Name }},
		{title: "DIGEST", value: func(t Tag) string { return shortDigest(t.Digest) }},
		{title: "KIND", value: func(t Tag) string { return t.Kind }},
		{title: "SIGNED", value: func(t Tag) string { return signed(t.Signatures, t.Verification) }},
		{title: "ATTACHED", value: func(t Tag) string { return strings.Join(t.Attached, ",") }},
		{title: "CREATED", value: func(t Tag) string { return timestamp(t.Created) }},
		{title: "PUSHED", value: func(t Tag) string { return timestamp(t.Pushed) }, optional: true},
		{title: "PULLED", value: func(t Tag) string { return timestamp(t.Pulled) }, optional: true},
		{title: "VULNS", value: func(t Tag) string { return vulns(t.Vulnerabilities) }, optional: true},
		{title: "INFO", value: tagInfo},
	}, tags)
}

// tagInfo sums up a tag in one cell, as the INFO column of the TUI does.
func tagInfo(t Tag) string {
	switch {
	case t.Error != "":
		return "error: " + t.Error
	case t.Subject != "":
		return fmt.Sprintf("→ %s (%s)", shortDigest(t.Subject), t.Scheme)
	case t.Chart != nil:
		var parts []string
		if t.Chart.Deprecated {
			parts = append(parts, "deprecated")
		}
		if t.Chart.AppVersion != "" {
			parts = append(parts, "app "+t.Chart.AppVersion)
		}
		if t.Chart.Description != "" {
			parts = append(parts, t.Chart.Description)
		}
		return strings.Join(parts, " · ")
	case len(t.Platforms) > 0:
		return strings.Join(t.Platforms, ", ")
	case t.ArtifactType != "":
		return t.ArtifactType
	case t.Layers > 0:
		unit := "layers"
		if t.Layers == 1 {
			unit = "layer"
		}
		return fmt.Sprintf("%d %s, %s", t.Layers, unit, humanSize(t.Size))
	}
	return t.Warning
}

// signed is the SIGNED cell: the verification status and the formats.
func signed(formats []string, v *Verification) string {
	f := strings.Join(formats, ",")
	if v == nil {
		return f
	}
	return v.Status + " (" + f + ")"
}

func vulns(v *Vulnerabilities) string {
	if v == nil {
		return ""
	}
	if v.Status != "" && !strings.EqualFold(v.Status, "success") {
		return strings.ToLower(v.Status)
	}
	var parts []string
	for _, p := range []struct {
		label string
		n     int
	}{{"C", v.Critical}, {"H", v.High}, {"M", v.Medium}, {"L", v.Low}, {"U", v.Unknown}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf("%s%d", p.label, p.n))
		}
	}
	if len(parts) == 0 {
		return "clean"
	}
	return strings.Join(parts, " ")
}

// field is a labeled line of a summary. A field without a label continues
// the one before it.
type field struct{ label, value string }

// writeFields prints a summary, leaving out the fields without a value.
func writeFields(w io.Writer, fields []field) error {
	for _, f := range fields {
		if f.value == "" {
			continue
		}
		label := f.label
		if label != "" {
			label += ":"
		}
		if _, err := fmt.Fprintf(w, "%-15s%s\n", label, clean(f.value)); err != nil {
			return err
		}
	}
	return nil
}

// WriteManifest prints a manifest as a summary followed by its entries.
func WriteManifest(w io.Writer, m *Manifest) error {
	fields := []field{
		{"Reference", m.Repository + refSeparator(m.Reference) + m.Reference},
		{"Digest", m.Digest},
		{"Media type", m.MediaType},
		{"Kind", m.Kind},
		{"Artifact type", m.ArtifactType},
		{"Size", humanSize(m.Size)},
		{"Created", timestamp(m.Created)},
		{"Subject", m.Subject},
		{"Signatures", describeSignatures(m.Signatures, m.Verification)},
		{"Attached", strings.Join(m.Attached, ", ")},
	}
	for i, k := range slices.Sorted(maps.Keys(m.Annotations)) {
		label := ""
		if i == 0 {
			label = "Annotations"
		}
		fields = append(fields, field{label, k + "=" + m.Annotations[k]})
	}
	if err := writeFields(w, fields); err != nil {
		return err
	}
	fmt.Fprintln(w)
	return writeTable(w, []column[Entry]{
		{title: "NAME", value: func(e Entry) string { return e.Name }},
		{title: "KIND", value: func(e Entry) string { return e.Kind }},
		{title: "DIGEST", value: func(e Entry) string { return shortDigest(e.Digest) }},
		{title: "MEDIA TYPE", value: func(e Entry) string { return e.MediaType }},
		{title: "SIZE", value: func(e Entry) string { return humanSize(e.Size) }},
		{title: "TITLE", value: func(e Entry) string { return e.Title }, optional: true},
	}, m.Entries)
}

// WriteVerifyResult prints the outcome of beagle verify: a summary and a
// row per signature.
func WriteVerifyResult(w io.Writer, r *VerifyResult) error {
	result := "verified"
	if !r.Verified {
		result = "not verified: " + r.Reason
	}
	if err := writeFields(w, []field{
		{"Reference", r.Repository + refSeparator(r.Reference) + r.Reference},
		{"Digest", r.Digest},
		{"Trust", r.Trust},
		{"Result", result},
	}); err != nil {
		return err
	}
	if len(r.Signatures) == 0 {
		return nil
	}
	fmt.Fprintln(w)
	return writeTable(w, []column[SignatureResult]{
		{title: "SIGNATURE", value: func(s SignatureResult) string { return shortSignature(s.Signature) }},
		{title: "FORMAT", value: func(s SignatureResult) string { return s.Format }},
		{title: "STATUS", value: func(s SignatureResult) string { return s.Status }},
		{title: "SIGNER", value: func(s SignatureResult) string {
			if s.Signer == "" && s.Key != "" {
				return "key " + s.Key
			}
			return s.Signer
		}},
		{title: "ISSUER", value: func(s SignatureResult) string { return s.Issuer }, optional: true},
		{title: "TIME", value: func(s SignatureResult) string { return timestamp(s.Time) }, optional: true},
		{title: "REASON", value: func(s SignatureResult) string {
			if s.Expected != "" {
				return s.Reason + " (expected " + s.Expected + ")"
			}
			return s.Reason
		}, optional: true},
	}, r.Signatures)
}

// shortSignature shortens a signature reference: a digest, or a cosign
// legacy tag sha256-<hex>.sig.
func shortSignature(ref string) string {
	st, ok := oci.ParseSubjectTag(ref)
	if !ok {
		return shortDigest(ref)
	}
	short := strings.Replace(shortDigest(st.Subject.String()), ":", "-", 1) + "…"
	if _, suffix, found := strings.Cut(ref, "."); found {
		short += "." + suffix
	}
	return short
}

func refSeparator(ref string) string {
	if strings.Contains(ref, ":") {
		return "@"
	}
	return ":"
}

// describeSignatures says who signed and how the signature checked out.
func describeSignatures(formats []string, v *Verification) string {
	if len(formats) == 0 {
		return "none"
	}
	if v == nil {
		return strings.Join(formats, ", ") + " (not verified)"
	}
	s := v.Status + " (" + v.Format + ")"
	switch {
	case v.Signer != "":
		s += ", signer " + v.Signer
	case v.Key != "":
		s += ", key " + v.Key
	}
	if v.Issuer != "" {
		s += ", issuer " + v.Issuer
	}
	if v.Expected != "" {
		s += ", expected " + v.Expected
	}
	if v.Reason != "" {
		s += ": " + v.Reason
	}
	return s
}

func shortDigest(d string) string {
	if alg, enc, ok := strings.Cut(d, ":"); ok && len(enc) > 12 {
		return alg + ":" + enc[:12]
	}
	return d
}

// timestamp renders a time as the TUI does: local time, to the second.
func timestamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func count(n int64) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprint(n)
}

func humanSize(n int64) string {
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

// clean makes control characters in text from a registry visible, so a
// table cannot send escape sequences to the terminal, and keeps a cell on
// one line.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x20:
			// The control pictures block: ␛ for ESC, ␊ for LF.
			return 0x2400 + r
		case r == 0x7f:
			return '␡'
		case r >= 0x80 && r < 0xa0:
			return utf8.RuneError
		}
		return r
	}, s)
}
