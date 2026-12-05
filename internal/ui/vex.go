package ui

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/content"
	"github.com/beagle-oci/beagle/internal/oci"
)

// VEX documents are applied to the vulnerability reports of the artifact
// they are attached to: the content view of a report looks for VEX next to
// it (other layers of the same manifest) and attached to its subject and the
// subject's ancestors in the referrer tree (the index of a platform image).

// documentSubject returns what a manifest of attached content is about: its
// subject field, the digest in a cosign legacy tag, or the image a BuildKit
// attestation manifest describes.
func documentSubject(m *oci.Manifest, reference string) (digest.Digest, bool) {
	if s, ok := signatureSubject(m, reference); ok {
		return s, true
	}
	for _, ann := range []map[string]string{m.Descriptor.Annotations, m.Annotations} {
		if d, err := digest.Parse(ann[oci.AnnotationDockerReferenceDigest]); err == nil {
			return d, true
		}
	}
	return "", false
}

// isVEXType reports whether a predicate, artifact or media type names VEX.
func isVEXType(t string) bool {
	t = strings.ToLower(t)
	return strings.Contains(t, "vex") || strings.Contains(t, "csaf")
}

// isCycloneDX reports whether a type names CycloneDX, which may be a VEX
// document as well as an SBOM: cosign attest --type cyclonedx says nothing
// more.
func isCycloneDX(t string) bool {
	return strings.Contains(strings.ToLower(t), "cyclonedx")
}

// maxVEXProbe caps the CycloneDX documents read to find out whether they are
// VEX. VEX documents are small; SBOMs often are not.
const maxVEXProbe = 1 << 20

// vexCandidate says how a manifest may hold VEX: vex for VEX by its type,
// probe for CycloneDX of any kind.
type vexCandidate struct{ vex, probe bool }

// mayHoldVEX judges by its descriptor whether a referrer may hold a VEX
// document, so SBOMs and other large documents are not downloaded.
func mayHoldVEX(d ocispec.Descriptor) vexCandidate {
	t := d.ArtifactType
	switch oci.ClassifyDescriptor(d) {
	case oci.KindVEX:
		return vexCandidate{vex: true}
	case oci.KindAttestation:
		t = d.Annotations[oci.AnnotationSigstorePredicateType]
	case oci.KindSBOM:
	default:
		return vexCandidate{}
	}
	return vexCandidate{vex: isVEXType(t), probe: isCycloneDX(t)}
}

// wantLayer reports whether to read a layer of a candidate manifest when
// looking for VEX. Attestation layers say what they hold by their predicate
// type; manifests that hold attestations of any kind (cosign .att tags) are
// read by it alone.
func wantLayer(c vexCandidate, byLayer bool, l ocispec.Descriptor) bool {
	if !isTextual(l.MediaType) || l.Size > maxDocumentSize {
		return false
	}
	if pt := layerPredicate(l); pt != "" || byLayer {
		c = vexCandidate{vex: isVEXType(pt), probe: isCycloneDX(pt)}
	}
	return c.vex || (c.probe && l.Size <= maxVEXProbe)
}

// layerPredicate returns the predicate type cosign or BuildKit note on an
// attestation layer.
func layerPredicate(l ocispec.Descriptor) string {
	return cmp.Or(l.Annotations[oci.AnnotationPredicateType], l.Annotations[oci.AnnotationInTotoPredicateType])
}

// loadVEX reads the VEX documents attached to the subjects: referrers that
// are VEX or VEX attestations, and the VEX layers of cosign legacy .att
// tags, plus small CycloneDX documents, which may be VEX. Layers in skip are
// not read again. It returns what it could read and the first error.
func loadVEX(ctx context.Context, c *oci.Client, repo string, subjects []digest.Digest, skip map[digest.Digest]bool) ([]*content.Document, error) {
	var docs []*content.Document
	var first error
	keep := func(err error) {
		if first == nil {
			first = err
		}
	}
	type candidate struct {
		desc ocispec.Descriptor
		vexCandidate
		// byLayer judges the layers by their predicate type alone.
		byLayer bool
	}
	for _, s := range subjects {
		var cands []candidate
		refs, err := c.Referrers(ctx, repo, ocispec.Descriptor{Digest: s})
		if err != nil {
			keep(err)
		}
		for _, r := range refs {
			if vc := mayHoldVEX(r); vc.vex || vc.probe {
				cands = append(cands, candidate{desc: r, vexCandidate: vc})
			}
		}
		for _, t := range c.CosignTags(ctx, repo, s) {
			if t.Kind == oci.KindAttestation {
				cands = append(cands, candidate{desc: t.Descriptor, byLayer: true})
			}
		}
		for _, cand := range cands {
			m, err := c.FetchManifest(ctx, repo, cand.desc)
			if err != nil {
				keep(err)
				continue
			}
			for _, l := range m.Layers {
				if skip[l.Digest] || !wantLayer(cand.vexCandidate, cand.byLayer, l) {
					continue
				}
				skip[l.Digest] = true
				doc, err := loadLayer(ctx, c, repo, l)
				if err != nil {
					keep(err)
					continue
				}
				if doc.HasStatements() {
					docs = append(docs, doc)
				}
			}
		}
	}
	return docs, first
}

// applyVEX marks the findings of the reports among docs with the VEX
// statements of the other documents and of those attached to the subjects.
func applyVEX(ctx context.Context, c *oci.Client, repo string, docs []documentPart, subjects []digest.Digest) []documentPart {
	if !slices.ContainsFunc(docs, func(p documentPart) bool { return p.doc.HasFindings() }) {
		return docs
	}
	var vex []*content.Document
	skip := map[digest.Digest]bool{}
	for _, p := range docs {
		skip[p.layer.Digest] = true
		if p.doc.HasStatements() {
			vex = append(vex, p.doc)
		}
	}
	attached, err := loadVEX(ctx, c, repo, subjects, skip)
	vex = append(vex, attached...)
	digests := make([]string, len(subjects))
	for i, s := range subjects {
		digests[i] = s.String()
	}
	out := make([]documentPart, len(docs))
	for i, p := range docs {
		if p.doc.HasFindings() {
			doc := content.ApplyVEX(p.doc, vex, digests...)
			if err != nil {
				doc = withVEXError(doc, err)
			}
			p.doc = doc
		}
		out[i] = p
	}
	return out
}

// withVEXError notes in the VEX field of doc, or a new one, that attached
// VEX documents could not be read.
func withVEXError(doc *content.Document, err error) *content.Document {
	copied := *doc
	copied.Fields = slices.Clone(doc.Fields)
	note := "cannot read attached VEX: " + err.Error()
	for i, f := range copied.Fields {
		if f.Label == "VEX" {
			copied.Fields[i].Value += "; " + note
			return &copied
		}
	}
	copied.Fields = append(copied.Fields, content.Field{Label: "VEX", Value: note})
	return &copied
}
