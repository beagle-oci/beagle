package oci

import (
	"context"
	"errors"
	"fmt"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote"
)

// Docker image manifest schema 1 media types. The format is deprecated since
// 2017 and Docker no longer pulls it, but registries still hold old images in
// it (registry.k8s.io for Kubernetes 1.3, for example). They answer 404 to
// clients that do not ask for schema 1, as beagle does not.
const (
	MediaTypeDockerSchema1       = "application/vnd.docker.distribution.manifest.v1+json"
	MediaTypeDockerSchema1Signed = "application/vnd.docker.distribution.manifest.v1+prettyjws"
)

// Schema1Error reports a manifest in Docker schema 1, which beagle does not
// read. Descriptor is what the registry reports for it.
type Schema1Error struct {
	Descriptor ocispec.Descriptor
}

func (e *Schema1Error) Error() string {
	return fmt.Sprintf("%s is a Docker schema 1 manifest, a format deprecated since 2017 that beagle does not read", shortDigestOf(e.Descriptor))
}

func shortDigestOf(d ocispec.Descriptor) string {
	if s := d.Digest.String(); len(s) > 19 {
		return s[:19]
	}
	return "this"
}

// ResolveTag resolves a tag like Resolve, and reports a Docker schema 1
// manifest as a *Schema1Error instead of "not found".
func (c *Client) ResolveTag(ctx context.Context, repo, tag string) (ocispec.Descriptor, error) {
	desc, err := c.Resolve(ctx, repo, tag)
	return desc, c.schema1(ctx, repo, tag, err)
}

// schema1 checks whether reference, which the registry did not find, exists
// as a Docker schema 1 manifest. It returns err unchanged otherwise.
func (c *Client) schema1(ctx context.Context, repo, reference string, err error) error {
	if !errors.Is(err, errdef.ErrNotFound) {
		return err
	}
	rr, rerr := c.registry.Repository(ctx, c.NormalizeRepository(repo))
	r, ok := rr.(*remote.Repository)
	if rerr != nil || !ok {
		return err
	}
	r.ManifestMediaTypes = []string{MediaTypeDockerSchema1Signed, MediaTypeDockerSchema1}
	desc, rerr := r.Resolve(ctx, reference)
	if rerr != nil || (desc.MediaType != MediaTypeDockerSchema1Signed && desc.MediaType != MediaTypeDockerSchema1) {
		return err
	}
	return &Schema1Error{Descriptor: desc}
}
