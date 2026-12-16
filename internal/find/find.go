package find

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/content"
	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/tagsort"
)

// Result is a package found in an SBOM.
type Result struct {
	Repository string
	Tag        string
	// Subject is the manifest the SBOM describes: the tagged image or
	// index, or, with Platform set, an image of the index.
	Subject  digest.Digest
	Platform string
	// SBOM is the manifest the SBOM is in, Layer the layer holding it.
	SBOM, Layer ocispec.Descriptor
	Package     content.Package
}

// Progress tells how far a search is.
type Progress struct {
	// Repositories is the number to search, known once they are listed;
	// Searched counts those done.
	Repositories, Searched int
	// Tags counts the tags searched, SBOMs the documents read.
	Tags, SBOMs int
	// Errors counts what could not be read; LastError is the latest.
	Errors    int
	LastError error
}

// Options configure a search.
type Options struct {
	Client *oci.Client
	// Repositories lists the repositories to search. It runs in the
	// background; it may return some together with an error.
	Repositories func(ctx context.Context) ([]string, error)
	Query        Query
	// Tags is how many tags of each repository to search, the highest
	// versions first (tagsort.ByVersion); 0 searches all.
	Tags int
	// Concurrency is how many repositories are searched at once; 4 if 0.
	Concurrency int
	// MaxSize is the largest SBOM read, in bytes.
	MaxSize int64
	// Cache keeps the packages of the SBOMs read; optional.
	Cache *Cache
	// Timeout bounds each step: listing the tags of a repository,
	// resolving a tag, finding what is attached to an image, reading an
	// SBOM. 0 means no limit.
	Timeout time.Duration
}

// step returns the context for one step of the search.
func (o Options) step(ctx context.Context) (context.Context, context.CancelFunc) {
	if o.Timeout <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, o.Timeout)
}

// Search is a search running in the background.
type Search struct {
	cancel context.CancelFunc

	mu       sync.Mutex
	results  []Result
	progress Progress
	done     bool
	err      error
}

// Start starts a search; Stop ends it early.
func Start(ctx context.Context, opts Options) *Search {
	ctx, cancel := context.WithCancel(ctx)
	s := &Search{cancel: cancel}
	if opts.Cache == nil {
		opts.Cache = NewCache()
	}
	opts.Concurrency = cmp.Or(opts.Concurrency, 4)
	go s.run(ctx, opts)
	return s
}

// Stop ends the search; the results so far stay.
func (s *Search) Stop() { s.cancel() }

// Since returns the results from index from on, the progress and whether
// the search is over. err says why it ended early: the repositories could
// not be listed, or Stop.
func (s *Search) Since(from int) (results []Result, p Progress, done bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if from < len(s.results) {
		results = slices.Clone(s.results[from:])
	}
	return results, s.progress, s.done, s.err
}

func (s *Search) update(f func(p *Progress)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.progress)
}

func (s *Search) fail(err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	s.update(func(p *Progress) { p.Errors, p.LastError = p.Errors+1, err })
}

func (s *Search) run(ctx context.Context, o Options) {
	defer func() {
		s.mu.Lock()
		s.done = true
		if s.err == nil && ctx.Err() != nil {
			s.err = ctx.Err()
		}
		s.mu.Unlock()
		s.cancel()
	}()
	repos, err := o.Repositories(ctx)
	if err != nil {
		if len(repos) == 0 {
			s.mu.Lock()
			s.err = err
			s.mu.Unlock()
			return
		}
		s.fail(err)
	}
	s.update(func(p *Progress) { p.Repositories = len(repos) })

	work := make(chan string)
	var wg sync.WaitGroup
	for range o.Concurrency {
		wg.Go(func() {
			for repo := range work {
				s.searchRepository(ctx, o, repo)
				s.update(func(p *Progress) { p.Searched++ })
			}
		})
	}
feed:
	for _, repo := range repos {
		select {
		case work <- repo:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
}

// SelectTags picks the tags to search: the first n by version, leaving out
// the sha256-<hex> tags of signatures and referrers. n <= 0 picks all.
func SelectTags(tags []string, n int) []string {
	out := slices.DeleteFunc(slices.Clone(tags), func(t string) bool {
		_, ok := oci.ParseSubjectTag(t)
		return ok
	})
	slices.SortStableFunc(out, tagsort.ByVersion)
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

func (s *Search) searchRepository(ctx context.Context, o Options, repo string) {
	tctx, cancel := o.step(ctx)
	tags, err := o.Client.Tags(tctx, repo)
	cancel()
	if err != nil {
		s.fail(fmt.Errorf("%s: %w", repo, err))
		return
	}
	// Tags of the same manifest are searched once.
	found := map[digest.Digest][]Result{}
	for _, tag := range SelectTags(tags, o.Tags) {
		if ctx.Err() != nil {
			return
		}
		tctx, cancel := o.step(ctx)
		desc, err := o.Client.ResolveTag(tctx, repo, tag)
		cancel()
		if err != nil {
			s.fail(fmt.Errorf("%s:%s: %w", repo, tag, err))
			continue
		}
		results, ok := found[desc.Digest]
		if !ok {
			results = s.searchImage(ctx, o, repo, desc)
			found[desc.Digest] = results
		}
		s.mu.Lock()
		s.progress.Tags++
		for _, r := range results {
			r.Repository, r.Tag = repo, tag
			s.results = append(s.results, r)
		}
		s.mu.Unlock()
	}
}

// attached is a manifest attached to a subject that may hold an SBOM.
type attached struct {
	node     *oci.TreeNode
	subject  digest.Digest
	platform string
}

// searchImage searches the SBOMs attached to desc and, for an index, to its
// images, including the attestation manifests of BuildKit.
func (s *Search) searchImage(ctx context.Context, o Options, repo string, desc ocispec.Descriptor) []Result {
	tctx, cancel := o.step(ctx)
	tree, err := o.Client.ReferrerTree(tctx, repo, desc, oci.TreeOptions{MaxDepth: 1, Concurrency: 2})
	cancel()
	if err != nil {
		s.fail(fmt.Errorf("%s@%s: %w", repo, desc.Digest, err))
		return nil
	}
	var candidates []attached
	platforms := map[digest.Digest]string{}
	for _, c := range tree.Children {
		if c.Source == oci.SourcePlatform && c.Kind != oci.KindAttestation {
			platforms[c.Descriptor.Digest] = c.Label
		}
	}
	var walk func(n *oci.TreeNode, subject digest.Digest, platform string)
	walk = func(n *oci.TreeNode, subject digest.Digest, platform string) {
		if n.Err != nil {
			s.fail(fmt.Errorf("%s@%s: %w", repo, n.Descriptor.Digest, n.Err))
		}
		for _, c := range n.Children {
			switch {
			case c.Source == oci.SourcePlatform && c.Kind == oci.KindAttestation:
				// BuildKit's attestations of an image, an entry of the index.
				d := digest.Digest(c.Descriptor.Annotations[oci.AnnotationDockerReferenceDigest])
				candidates = append(candidates, attached{node: c, subject: cmp.Or(d, subject), platform: platforms[d]})
			case c.Source == oci.SourcePlatform:
				walk(c, c.Descriptor.Digest, c.Label)
			case mayHoldSBOM(c):
				candidates = append(candidates, attached{node: c, subject: subject, platform: platform})
			}
		}
	}
	walk(tree, desc.Digest, "")

	var out []Result
	for _, a := range candidates {
		if ctx.Err() != nil {
			break
		}
		out = append(out, s.searchAttached(ctx, o, repo, a)...)
	}
	return out
}

// mayHoldSBOM reports whether an attached manifest may hold an SBOM, going
// by its descriptor.
func mayHoldSBOM(n *oci.TreeNode) bool {
	switch n.Kind {
	case oci.KindSBOM:
		return true
	case oci.KindAttestation:
		pt := n.Descriptor.Annotations[oci.AnnotationSigstorePredicateType]
		return pt == "" || isSBOMType(pt)
	}
	return false
}

// isSBOMType reports whether a media or predicate type is that of an SBOM.
func isSBOMType(t string) bool {
	t = strings.ToLower(t)
	return strings.Contains(t, "spdx") || strings.Contains(t, "cyclonedx") || strings.Contains(t, "sbom") || strings.Contains(t, "syft")
}

// searchAttached reads the SBOMs in the layers of an attached manifest.
// Layers that are another attestation or no document are left out.
func (s *Search) searchAttached(ctx context.Context, o Options, repo string, a attached) []Result {
	tctx, cancel := o.step(ctx)
	m, err := o.Client.FetchManifest(tctx, repo, a.node.Descriptor)
	cancel()
	if err != nil {
		s.fail(fmt.Errorf("%s@%s: %w", repo, a.node.Descriptor.Digest, err))
		return nil
	}
	var out []Result
	for _, l := range m.Layers {
		pt := cmp.Or(l.Annotations[oci.AnnotationInTotoPredicateType], l.Annotations[oci.AnnotationPredicateType])
		if pt != "" && !isSBOMType(pt) || !isDocument(l.MediaType) {
			continue
		}
		if l.Size > o.MaxSize {
			s.fail(fmt.Errorf("%s@%s: the SBOM is larger than %d MiB", repo, m.Descriptor.Digest, o.MaxSize>>20))
			continue
		}
		tctx, cancel := o.step(ctx)
		pkgs, err := o.Cache.packages(tctx, o.Client, repo, l, o.MaxSize)
		cancel()
		if err != nil {
			s.fail(fmt.Errorf("%s@%s: %w", repo, m.Descriptor.Digest, err))
			continue
		}
		if pkgs == nil {
			continue
		}
		s.update(func(p *Progress) { p.SBOMs++ })
		for _, p := range pkgs {
			if o.Query.Matches(p) {
				out = append(out, Result{Subject: a.subject, Platform: a.platform, SBOM: m.Descriptor, Layer: l, Package: p})
			}
		}
	}
	return out
}

// isDocument reports whether a layer may be a document rather than an
// archive or an image layer.
func isDocument(mediaType string) bool {
	mt := strings.ToLower(mediaType)
	return !strings.Contains(mt, "tar") && !strings.Contains(mt, "gzip") && !strings.Contains(mt, "zstd")
}

// Cache keeps the packages of the SBOMs read, by the digest of the layer
// they are in, so searching them again needs no requests. It is safe for
// concurrent use.
type Cache struct {
	mu   sync.Mutex
	docs map[digest.Digest]*cached
}

type cached struct {
	once sync.Once
	pkgs []content.Package
	err  error
}

// NewCache returns an empty cache.
func NewCache() *Cache { return &Cache{docs: map[digest.Digest]*cached{}} }

// packages reads and parses layer once. It returns nil for a document that
// is no SBOM. Errors are not kept, so the next search tries again.
func (c *Cache) packages(ctx context.Context, client *oci.Client, repo string, layer ocispec.Descriptor, maxSize int64) ([]content.Package, error) {
	c.mu.Lock()
	e := c.docs[layer.Digest]
	if e == nil {
		e = &cached{}
		c.docs[layer.Digest] = e
	}
	c.mu.Unlock()
	e.once.Do(func() {
		data, err := client.FetchBlob(ctx, repo, layer, maxSize)
		if err != nil {
			e.err = err
			return
		}
		doc, err := content.Parse(data)
		switch {
		case errors.Is(err, content.ErrUnsupported), errors.Is(err, content.ErrNoContent):
		case err != nil:
			e.err = err
		default:
			e.pkgs = doc.Packages
		}
	})
	if e.err != nil {
		c.mu.Lock()
		if c.docs[layer.Digest] == e {
			delete(c.docs, layer.Digest)
		}
		c.mu.Unlock()
	}
	return e.pkgs, e.err
}
