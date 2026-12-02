package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/compare"
	"github.com/beagle-oci/beagle/internal/content"
	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/sigverify"
)

// compareRef names a manifest to compare.
type compareRef struct {
	repo, ref string
	// platform picks a platform manifest of an index.
	platform string
}

// label names the manifest in the comparison: the tag or short digest, the
// repository if the two differ, the platform if one was picked.
func (r compareRef) label(withRepo bool) string {
	ref := r.ref
	if digest.Digest(ref).Validate() == nil {
		ref = shortDigest(digest.Digest(ref))
	}
	if withRepo {
		sep := ":"
		if strings.Contains(ref, ":") {
			sep = "@"
		}
		ref = r.repo + sep + ref
	}
	if r.platform != "" {
		ref += " " + r.platform
	}
	return ref
}

// newCompareView compares two manifests: old and new, as far as the caller
// knows. Enter on a platform present on both sides compares the two
// platform manifests.
func newCompareView(old, new compareRef) *documentView {
	withRepo := old.repo != new.repo
	subject := new.repo + " " + old.label(false) + " → " + new.label(false)
	if withRepo {
		subject = old.label(true) + " → " + new.label(true)
	}
	crumb := "compare"
	if new.platform != "" {
		crumb = new.platform
	}
	v := newTableView(new.repo, crumb, subject)
	v.titleText = "compare"
	v.load = func(ctx context.Context, e *env) (*content.Document, ocispec.Descriptor, error) {
		var sides [2]compare.Side
		var errs [2]error
		var wg sync.WaitGroup
		for i, r := range []compareRef{old, new} {
			wg.Go(func() { sides[i], errs[i] = loadSide(ctx, e, r, r.label(withRepo)) })
		}
		wg.Wait()
		if err := errors.Join(errs[:]...); err != nil {
			return nil, ocispec.Descriptor{}, err
		}
		return compare.Compare(sides[0], sides[1]), ocispec.Descriptor{}, nil
	}
	v.openHint = func(table string) string {
		if table == compare.Platforms {
			return "compare platform"
		}
		return ""
	}
	v.open = func(table string, r content.Row) tea.Cmd {
		if table != compare.Platforms {
			return nil
		}
		switch r.Severity {
		case compare.Added, compare.Removed:
			return flash(flashWarn, "%s is only in one of them", r.Copy)
		}
		o, n := old, new
		o.platform, n.platform = r.Copy, r.Copy
		return push(newCompareView(o, n))
	}
	return v
}

// loadSide fetches a manifest with its image config, attachments and the
// verdict on its signatures.
func loadSide(ctx context.Context, e *env, r compareRef, name string) (compare.Side, error) {
	m, err := e.client.FetchManifestReference(ctx, r.repo, r.ref)
	if err != nil {
		return compare.Side{}, fmt.Errorf("%s: %w", name, err)
	}
	if r.platform != "" && m.IsIndex() {
		d, ok := compare.Platform(m, r.platform)
		if !ok {
			return compare.Side{}, fmt.Errorf("%s: no %s manifest", name, r.platform)
		}
		if m, err = e.client.FetchManifest(ctx, r.repo, d); err != nil {
			return compare.Side{}, fmt.Errorf("%s: %w", name, err)
		}
	}
	s := compare.Side{Name: name, Manifest: m}
	if c := m.Config; c != nil && (c.MediaType == ocispec.MediaTypeImageConfig || c.MediaType == oci.MediaTypeDockerConfig) {
		if data, err := e.client.FetchBlob(ctx, r.repo, *c, oci.DefaultMaxBlobSize); err == nil {
			var img ocispec.Image
			if json.Unmarshal(data, &img) == nil {
				s.Config = &img
			}
		}
	}
	// Cosign legacy tags are found by name; listing all tags of a large
	// repository costs more than asking for these.
	var tags []string
	for _, suffix := range []string{".sig", ".att", ".sbom"} {
		tag := strings.Replace(m.Descriptor.Digest.String(), ":", "-", 1) + suffix
		if _, err := e.client.Resolve(ctx, r.repo, tag); err == nil {
			tags = append(tags, tag)
		}
	}
	a, _ := e.client.Attachments(ctx, r.repo, m.Descriptor, tags)
	item := tagItem{attach: &a}
	s.Attached = strings.Join(item.attachedLabels(), " ")
	s.Signatures = signatureSummary(ctx, e, r.repo, m.Descriptor.Digest, a)
	return s, nil
}

// signatureSummary sums up the signatures of a manifest: the verdict, the
// formats and who signed.
func signatureSummary(ctx context.Context, e *env, repo string, subject digest.Digest, a oci.Attachments) string {
	if !a.Signed() {
		return "unsigned"
	}
	formats := strings.Join(a.Signatures, ", ")
	if e.verifier == nil {
		return formats + " (not verified)"
	}
	r := sigverify.Best(e.verifier.Signatures(ctx, e.client, repo, subject, a.SignatureRefs))
	s := verificationMark(&r) + " " + formats
	switch {
	case r.Key != "":
		s += ", key " + r.Key
	case r.Signer != "":
		s += ", " + r.Signer
	}
	return s
}
