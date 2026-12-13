package oci

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	ocilayout "oras.land/oras-go/v2/content/oci"
	"oras.land/oras-go/v2/registry/remote"
)

// LayoutOptions say what SaveLayout copies.
type LayoutOptions struct {
	// Platform selects one manifest of an index; nil copies all of them.
	Platform *ocispec.Platform
	// Referrers also copies what is attached, as ReferrerTree finds it:
	// referrers, recursively, and cosign's legacy tags, which keep their
	// tag in the layout.
	Referrers bool
	// Progress, if set, counts the bytes read from the registry.
	Progress *atomic.Int64
}

// LayoutResult says what SaveLayout copied.
type LayoutResult struct {
	// Root is the manifest at the reference, or the platform's manifest.
	Root ocispec.Descriptor
	// Referrers counts the attached manifests copied.
	Referrers int
	// Warnings lists attachments that could not be listed.
	Warnings []string
}

// ErrNotLayoutDir is returned for a directory that holds files but no OCI
// image layout.
var ErrNotLayoutDir = errors.New("is neither empty nor an OCI image layout")

// PrepareLayout makes dir ready for SaveLayout: it creates it if it does
// not exist (its parent must) and accepts an empty directory or an OCI
// image layout, which SaveLayout adds to. created tells the caller it may
// remove the directory again if saving fails.
func PrepareLayout(dir string) (created bool, err error) {
	fi, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.Mkdir(dir, 0o755); err != nil {
			return false, err
		}
		return true, nil
	case err != nil:
		return false, err
	case !fi.IsDir():
		return false, fmt.Errorf("%s exists and is no directory", dir)
	}
	if IsLayout(dir) {
		return false, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	if len(entries) > 0 {
		return false, fmt.Errorf("%s %w", dir, ErrNotLayoutDir)
	}
	return false, nil
}

// IsLayout reports whether dir holds an OCI image layout.
func IsLayout(dir string) bool {
	fi, err := os.Stat(filepath.Join(dir, ocispec.ImageLayoutFile))
	return err == nil && fi.Mode().IsRegular()
}

// SaveLayout copies the manifest at reference (a tag or digest), with
// everything it references, into the OCI image layout in dir, which
// PrepareLayout set up. A tag names the manifest in the layout's
// index.json. Every blob and manifest is checked against its digest before
// it is stored, and the layout stays consistent if copying stops halfway.
func (c *Client) SaveLayout(ctx context.Context, repo, reference, dir string, opts LayoutOptions) (LayoutResult, error) {
	r, err := c.repository(repo)
	if err != nil {
		return LayoutResult{}, err
	}
	store, err := ocilayout.NewWithContext(ctx, dir)
	if err != nil {
		return LayoutResult{}, err
	}
	src := &countingRepository{Repository: r, n: opts.Progress}
	var res LayoutResult
	if res.Root, err = src.Resolve(ctx, reference); err != nil {
		return res, err
	}
	if opts.Platform != nil {
		var copyOpts oras.CopyOptions
		copyOpts.WithTargetPlatform(opts.Platform)
		if res.Root, err = copyOpts.MapRoot(ctx, src, res.Root); err != nil {
			return res, fmt.Errorf("platform %s: %w", PlatformString(opts.Platform), err)
		}
	}
	if err := oras.CopyGraph(ctx, src, store, res.Root, oras.DefaultCopyGraphOptions); err != nil {
		return res, err
	}
	// A digest needs no name; the layout lists every manifest anyway.
	if !strings.Contains(reference, ":") {
		if err := store.Tag(ctx, res.Root, reference); err != nil {
			return res, err
		}
	}
	if !opts.Referrers {
		return res, nil
	}

	tree, err := c.ReferrerTree(ctx, repo, res.Root, TreeOptions{})
	if err != nil {
		return res, err
	}
	var walk func(n *TreeNode) error
	walk = func(n *TreeNode) error {
		if n.Err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("attachments of %s: %v", n.Descriptor.Digest, n.Err))
		}
		if n.Source == SourceReferrer || n.Source == SourceCosignTag {
			if err := oras.CopyGraph(ctx, src, store, n.Descriptor, oras.DefaultCopyGraphOptions); err != nil {
				return fmt.Errorf("attachment %s: %w", n.Descriptor.Digest, err)
			}
			res.Referrers++
			if n.Source == SourceCosignTag && n.Label != "" {
				if err := store.Tag(ctx, n.Descriptor, n.Label); err != nil {
					return err
				}
			}
		}
		for _, child := range n.Children {
			if err := walk(child); err != nil {
				return err
			}
		}
		return nil
	}
	return res, walk(tree)
}

// countingRepository counts the bytes fetched for progress.
type countingRepository struct {
	*remote.Repository
	n *atomic.Int64
}

func (r *countingRepository) Fetch(ctx context.Context, target ocispec.Descriptor) (io.ReadCloser, error) {
	rc, err := r.Repository.Fetch(ctx, target)
	if err != nil || r.n == nil {
		return rc, err
	}
	return &countingReadCloser{ReadCloser: rc, n: r.n}, nil
}

type countingReadCloser struct {
	io.ReadCloser
	n *atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.n.Add(int64(n))
	return n, err
}
