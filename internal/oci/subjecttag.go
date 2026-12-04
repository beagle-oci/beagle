package oci

import (
	"context"
	"strings"
	"sync"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// Tag schemes that encode a subject digest in the tag name.
const (
	// SchemeCosign is cosign's pre-OCI-1.1 convention:
	// sha256-<hex>.sig, sha256-<hex>.att and sha256-<hex>.sbom.
	SchemeCosign = "cosign"
	// SchemeReferrersTag is the OCI 1.1 referrers tag schema used by
	// registries without the referrers API: sha256-<hex>.
	SchemeReferrersTag = "referrers-tag"
)

// SubjectTag is a tag whose name points at another manifest.
type SubjectTag struct {
	Tag     string
	Subject digest.Digest
	Kind    Kind
	Scheme  string
}

// ParseSubjectTag recognizes cosign legacy tags and OCI referrers fallback
// tags.
func ParseSubjectTag(tag string) (SubjectTag, bool) {
	alg, rest, ok := strings.Cut(tag, "-")
	if !ok {
		return SubjectTag{}, false
	}
	switch digest.Algorithm(alg) {
	case digest.SHA256, digest.SHA512:
	default:
		return SubjectTag{}, false
	}
	encoded, suffix, _ := strings.Cut(rest, ".")
	d := digest.NewDigestFromEncoded(digest.Algorithm(alg), encoded)
	if d.Validate() != nil {
		return SubjectTag{}, false
	}
	st := SubjectTag{Tag: tag, Subject: d, Scheme: SchemeCosign}
	switch suffix {
	case "":
		st.Kind = KindReferrersIndex
		st.Scheme = SchemeReferrersTag
	case "sig":
		st.Kind = KindSignature
	case "att":
		st.Kind = KindAttestation
	case "sbom":
		st.Kind = KindSBOM
	default:
		return SubjectTag{}, false
	}
	return st, true
}

// CosignTag is a cosign legacy tag of a subject and what it resolves to.
type CosignTag struct {
	SubjectTag
	Descriptor ocispec.Descriptor
}

// cosignSuffixes are the cosign legacy tag suffixes, in display order.
var cosignSuffixes = []string{".sig", ".att", ".sbom"}

// CosignTags finds the cosign legacy tags of subject, sha256-<hex>.sig,
// .att and .sbom, by resolving them by name the way cosign does. The tag
// list is no guide: registry.k8s.io serves it from a regional mirror that
// lacks most signature tags and still lists some that are gone, while
// requests for the tags themselves go to where the signatures are.
func (c *Client) CosignTags(ctx context.Context, repo string, subject digest.Digest) []CosignTag {
	prefix := strings.Replace(subject.String(), ":", "-", 1)
	found := make([]*CosignTag, len(cosignSuffixes))
	var wg sync.WaitGroup
	for i, suffix := range cosignSuffixes {
		st, ok := ParseSubjectTag(prefix + suffix)
		if !ok {
			continue
		}
		wg.Go(func() {
			if desc, err := c.Resolve(ctx, repo, st.Tag); err == nil {
				found[i] = &CosignTag{SubjectTag: st, Descriptor: desc}
			}
		})
	}
	wg.Wait()
	var out []CosignTag
	for _, t := range found {
		if t != nil {
			out = append(out, *t)
		}
	}
	return out
}
