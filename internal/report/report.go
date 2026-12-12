// Package report reads what beagle shows without the TUI: repositories,
// tags with their supply chain details and manifests, as plain values that
// print as a table or JSON (beagle ls). No UI code.
package report

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/harbor"
	"github.com/beagle-oci/beagle/internal/meta"
	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/sigverify"
	"github.com/beagle-oci/beagle/internal/tagsort"
)

// requestTimeout bounds the registry requests for one tag or listing.
const requestTimeout = 60 * time.Second

// Source is the connection a report reads from, as cmd/beagle sets it up.
type Source struct {
	Client *oci.Client
	// Harbor, Meta, Lister and Verifier are optional.
	Harbor   *harbor.Client
	Meta     meta.Provider
	Lister   meta.Lister
	Verifier *sigverify.Verifier
	// PullLimited is set for Docker Hub, where manifest GETs count against
	// a pull rate limit: tag lists then only resolve digests.
	PullLimited bool
}

// Repository is a repository with what the registry's API says about it.
type Repository struct {
	Name        string    `json:"name"`
	Visibility  string    `json:"visibility,omitempty"`
	Artifacts   int64     `json:"artifacts,omitempty"`
	Pulls       int64     `json:"pulls,omitempty"`
	Stars       int       `json:"stars,omitempty"`
	Updated     time.Time `json:"updated,omitzero"`
	Source      string    `json:"source,omitempty"`
	Description string    `json:"description,omitempty"`
}

// Repositories lists repositories: those of a namespace where the registry
// has an API for it (GHCR, Docker Hub; namespace "" is the default one),
// those of a Harbor project ("" for all projects), or the catalog. A limit
// > 0 caps the list. An error with repositories is a warning: the list is
// incomplete (meta.ErrIncomplete).
func Repositories(ctx context.Context, src Source, namespace string, limit int) ([]Repository, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var out []Repository
	var err error
	switch {
	case src.Lister != nil:
		if namespace == "" {
			if namespace, err = src.Lister.DefaultNamespace(ctx); err != nil {
				return nil, err
			}
		}
		var repos []meta.Repository
		repos, err = src.Lister.Repositories(ctx, namespace)
		for _, r := range repos {
			out = append(out, Repository{
				Name: r.Name, Visibility: r.Visibility, Artifacts: int64(r.Versions), Pulls: r.Pulls,
				Stars: r.Stars, Updated: r.Updated.UTC(), Source: r.Source, Description: r.Description,
			})
		}
	case src.Harbor != nil:
		out, err = harborRepositories(ctx, src.Harbor, namespace)
	default:
		var names []string
		names, err = src.Client.Repositories(ctx, limit)
		for _, n := range names {
			out = append(out, Repository{Name: n})
		}
	}
	if err != nil && !errors.Is(err, meta.ErrIncomplete) {
		return nil, err
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, err
}

func harborRepositories(ctx context.Context, hc *harbor.Client, project string) ([]Repository, error) {
	projects, err := hc.Projects(ctx)
	if err != nil {
		return nil, err
	}
	var out []Repository
	found := false
	for _, p := range projects {
		if project != "" && p.Name != project {
			continue
		}
		found = true
		visibility := "private"
		if p.Metadata.Public == "true" {
			visibility = "public"
		}
		repos, err := hc.Repositories(ctx, p.Name)
		if err != nil {
			return nil, fmt.Errorf("project %s: %w", p.Name, err)
		}
		for _, r := range repos {
			out = append(out, Repository{
				Name: r.Name, Visibility: visibility, Artifacts: r.ArtifactCount, Pulls: r.PullCount,
				Updated: r.UpdateTime.UTC(), Description: r.Description,
			})
		}
	}
	if project != "" && !found {
		return nil, fmt.Errorf("no Harbor project %q (or no access to it)", project)
	}
	return out, nil
}

// Tag is a tag with its manifest and supply chain details.
type Tag struct {
	Name         string   `json:"tag"`
	Digest       string   `json:"digest,omitempty"`
	MediaType    string   `json:"mediaType,omitempty"`
	Kind         string   `json:"kind,omitempty"`
	ArtifactType string   `json:"artifactType,omitempty"`
	Platforms    []string `json:"platforms,omitempty"`
	// Layers and Size describe an image: its layer count and the size of
	// config and layers.
	Layers int    `json:"layers,omitempty"`
	Size   int64  `json:"size,omitempty"`
	Chart  *Chart `json:"chart,omitempty"`
	// Subject is the digest a cosign legacy or referrers fallback tag
	// (sha256-<hex>…) belongs to, Scheme which of them it is.
	Subject string `json:"subject,omitempty"`
	Scheme  string `json:"scheme,omitempty"`

	Created time.Time `json:"created,omitzero"`
	Pushed  time.Time `json:"pushed,omitzero"`
	Pulled  time.Time `json:"pulled,omitzero"`

	Signatures      []string         `json:"signatures,omitempty"`
	Verification    *Verification    `json:"verification,omitempty"`
	Attached        []string         `json:"attached,omitempty"`
	Vulnerabilities *Vulnerabilities `json:"vulnerabilities,omitempty"`

	Error string `json:"error,omitempty"`
	// Warning says what could not be found out, e.g. the attachments.
	Warning string `json:"warning,omitempty"`
}

// Chart sums up a Helm chart from its config.
type Chart struct {
	AppVersion  string `json:"appVersion,omitempty"`
	Description string `json:"description,omitempty"`
	Deprecated  bool   `json:"deprecated,omitempty"`
}

// Verification is the best result of verifying the attached signatures.
type Verification struct {
	Status           string    `json:"status"`
	Format           string    `json:"format,omitempty"`
	Signer           string    `json:"signer,omitempty"`
	Key              string    `json:"key,omitempty"`
	Issuer           string    `json:"issuer,omitempty"`
	SourceRepository string    `json:"sourceRepository,omitempty"`
	Time             time.Time `json:"time,omitzero"`
	Reason           string    `json:"reason,omitempty"`
	Expected         string    `json:"expected,omitempty"`
}

// Vulnerabilities is the scan summary a vendor API (Harbor) reports.
type Vulnerabilities struct {
	Status   string `json:"status,omitempty"`
	Critical int    `json:"critical"`
	High     int    `json:"high"`
	Medium   int    `json:"medium"`
	Low      int    `json:"low"`
	Unknown  int    `json:"unknown"`
	Scanner  string `json:"scanner,omitempty"`
}

// Sort orders for TagOptions.
const (
	SortRegistry = "registry"
	SortVersion  = "version"
	SortName     = "name"
)

// TagOptions select and order the tags.
type TagOptions struct {
	// All includes the sha256-* tags of cosign and the referrers fallback.
	All bool
	// Sort is SortRegistry (as the registry lists them), SortVersion
	// (highest first) or SortName.
	Sort string
	// Limit > 0 keeps the first tags after sorting; only they are read.
	Limit int
	// Concurrency limits the tags read at once; default 8.
	Concurrency int
}

// Tags lists the tags of a repository and reads the details of each: its
// manifest, attachments, signatures (verified if Source has a Verifier),
// build time and what a vendor API knows. On Docker Hub only the digest is
// read, because manifest GETs count against its pull rate limit. A tag that
// cannot be read has its Error set. An error with tags is a warning: the
// vendor API failed, the registry's own details are there.
func Tags(ctx context.Context, src Source, repo string, opts TagOptions) ([]Tag, error) {
	lctx, cancel := context.WithTimeout(ctx, requestTimeout)
	names, err := src.Client.Tags(lctx, repo)
	cancel()
	if err != nil {
		return nil, err
	}
	var regular, attached []Tag
	for _, n := range names {
		if st, ok := oci.ParseSubjectTag(n); ok {
			if opts.All {
				attached = append(attached, Tag{Name: n, Kind: st.Kind.String(), Subject: st.Subject.String(), Scheme: st.Scheme})
			}
			continue
		}
		regular = append(regular, Tag{Name: n})
	}
	tags := append(regular, attached...)
	switch opts.Sort {
	case SortVersion:
		slices.SortStableFunc(tags, func(a, b Tag) int { return tagsort.ByVersion(a.Name, b.Name) })
	case SortName:
		slices.SortStableFunc(tags, func(a, b Tag) int { return cmp.Compare(a.Name, b.Name) })
	}
	if opts.Limit > 0 && len(tags) > opts.Limit {
		tags = tags[:opts.Limit]
	}

	var infos map[string]meta.TagInfo
	if src.Meta != nil {
		mctx, cancel := context.WithTimeout(ctx, requestTimeout)
		infos, err = src.Meta.Tags(mctx, repo)
		cancel()
		if err != nil {
			infos = nil // the registry still has the rest
		}
	}

	sem := make(chan struct{}, cmp.Or(opts.Concurrency, 8))
	var wg sync.WaitGroup
	for i := range tags {
		wg.Add(1)
		sem <- struct{}{}
		go func(t *Tag) {
			defer func() { <-sem; wg.Done() }()
			readTag(ctx, src, repo, t)
			if info, ok := infos[t.Name]; ok {
				t.addMeta(info)
			}
		}(&tags[i])
	}
	wg.Wait()
	if err != nil {
		return tags, fmt.Errorf("%s: %w", src.Meta.Name(), err)
	}
	return tags, nil
}

// readTag fills in a tag's details, as the tag list of the TUI does.
func readTag(ctx context.Context, src Source, repo string, t *Tag) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var m *oci.Manifest
	var desc ocispec.Descriptor
	var err error
	if src.PullLimited {
		desc, err = src.Client.ResolveTag(ctx, repo, t.Name)
	} else {
		m, err = src.Client.FetchManifestReference(ctx, repo, t.Name)
		if m != nil {
			desc = m.Descriptor
		}
	}
	var s1 *oci.Schema1Error
	switch {
	case errors.As(err, &s1):
		t.Digest, t.MediaType, t.Kind = s1.Descriptor.Digest.String(), s1.Descriptor.MediaType, oci.KindSchema1.String()
		t.Warning = "Docker schema 1 manifest, not read"
		return
	case err != nil:
		t.Error = err.Error()
		return
	}
	t.Digest, t.MediaType = desc.Digest.String(), desc.MediaType
	if m == nil {
		t.Kind = oci.ClassifyDescriptor(desc).String()
		return
	}
	t.describe(m)
	if t.Subject != "" {
		return
	}
	if m.Config != nil && oci.ClassifyManifest(m) == oci.KindHelmChart {
		t.Chart = readChart(ctx, src.Client, repo, m)
	}
	t.Created, _ = src.Client.Created(ctx, repo, m)
	t.Created = t.Created.UTC()
	a, err := src.Client.Attachments(ctx, repo, desc)
	if err != nil {
		t.Warning = "attachments: " + err.Error()
	}
	t.addAttachments(a)
	t.Verification = verify(ctx, src, repo, desc, a)
}

// describe fills in what the manifest says.
func (t *Tag) describe(m *oci.Manifest) {
	t.Kind = oci.ClassifyManifest(m).String()
	t.ArtifactType = m.EffectiveArtifactType()
	if m.IsIndex() {
		t.Platforms = platforms(m)
		return
	}
	t.Layers, t.Size = len(m.Layers), m.ContentSize()
}

// platforms lists the platforms of an index, without attestation manifests.
func platforms(m *oci.Manifest) []string {
	var out []string
	for _, d := range m.Manifests {
		if d.Annotations[oci.AnnotationDockerReferenceType] == "attestation-manifest" {
			continue
		}
		if p := oci.PlatformString(d.Platform); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (t *Tag) addAttachments(a oci.Attachments) {
	t.Signatures = mergeSorted(t.Signatures, a.Signatures)
	t.Attached = merge(t.Attached, attachedLabels(a))
}

// attachedLabels names the kinds of attachments, as the ATTACHED column of
// the TUI does.
func attachedLabels(a oci.Attachments) []string {
	var out []string
	for _, k := range []struct {
		kind  oci.Kind
		label string
	}{{oci.KindSBOM, "sbom"}, {oci.KindAttestation, "att"}, {oci.KindVEX, "vex"}, {oci.KindVulnReport, "vuln"}, {oci.KindArtifact, "other"}} {
		if a.Kinds[k.kind] > 0 {
			out = append(out, k.label)
		}
	}
	return out
}

func (t *Tag) addMeta(info meta.TagInfo) {
	t.Pushed, t.Pulled = info.Pushed.UTC(), info.Pulled.UTC()
	t.Signatures = mergeSorted(t.Signatures, info.Signatures)
	t.Attached = merge(t.Attached, info.Attached)
	if v := info.Vulns; v != nil {
		t.Vulnerabilities = &Vulnerabilities{Status: v.Status, Critical: v.Critical, High: v.High, Medium: v.Medium, Low: v.Low, Unknown: v.Unknown, Scanner: v.Scanner}
	}
}

func merge(a, b []string) []string {
	for _, s := range b {
		if !slices.Contains(a, s) {
			a = append(a, s)
		}
	}
	return a
}

func mergeSorted(a, b []string) []string {
	out := merge(a, b)
	slices.Sort(out)
	return out
}

// verify checks the signatures in a, if the source has a verifier.
func verify(ctx context.Context, src Source, repo string, desc ocispec.Descriptor, a oci.Attachments) *Verification {
	if src.Verifier == nil || len(a.SignatureRefs) == 0 {
		return nil
	}
	r := sigverify.Best(src.Verifier.Signatures(ctx, src.Client, repo, desc.Digest, a.SignatureRefs))
	return &Verification{
		Status: r.Status.String(), Format: r.Format, Signer: r.Signer, Key: r.Key, Issuer: r.Issuer,
		SourceRepository: r.SourceRepository, Time: r.Time.UTC(), Reason: r.Reason, Expected: r.Expected,
	}
}

// maxChartConfig caps the config of a Helm chart, which repeats Chart.yaml.
const maxChartConfig = 64 << 10

func readChart(ctx context.Context, c *oci.Client, repo string, m *oci.Manifest) *Chart {
	if m.Config.Size > maxChartConfig {
		return nil
	}
	data, err := c.FetchBlob(ctx, repo, *m.Config, maxChartConfig)
	if err != nil {
		return nil
	}
	var ch Chart
	if json.Unmarshal(data, &ch) != nil || ch == (Chart{}) {
		return nil
	}
	ch.Description = strings.Join(strings.Fields(ch.Description), " ")
	return &ch
}

// Manifest is a manifest with its entries: the platforms of an index, or
// the config and layers of an image or artifact.
type Manifest struct {
	Repository   string            `json:"repository"`
	Reference    string            `json:"reference"`
	Digest       string            `json:"digest"`
	MediaType    string            `json:"mediaType"`
	Kind         string            `json:"kind"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Size         int64             `json:"size"`
	Subject      string            `json:"subject,omitempty"`
	Created      time.Time         `json:"created,omitzero"`
	Annotations  map[string]string `json:"annotations,omitempty"`

	Signatures   []string      `json:"signatures,omitempty"`
	Verification *Verification `json:"verification,omitempty"`
	Attached     []string      `json:"attached,omitempty"`

	Entries []Entry `json:"entries"`
	// Warning says what could not be found out, e.g. the attachments.
	Warning string `json:"warning,omitempty"`
}

// Entry is a platform manifest of an index, or the config or a layer.
type Entry struct {
	// Name is the platform, "attestation", "config" or "layer N".
	Name      string `json:"name"`
	Digest    string `json:"digest"`
	MediaType string `json:"mediaType"`
	Kind      string `json:"kind,omitempty"`
	Size      int64  `json:"size"`
	// Title is the file name or predicate type a layer is annotated with.
	Title       string            `json:"title,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// ReadManifest reads the manifest at reference (tag or digest) with its
// attachments.
func ReadManifest(ctx context.Context, src Source, repo, reference string) (*Manifest, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	m, err := src.Client.FetchManifestReference(ctx, repo, reference)
	if err != nil {
		return nil, err
	}
	out := &Manifest{
		Repository: repo, Reference: reference, Digest: m.Descriptor.Digest.String(), MediaType: m.MediaType,
		Kind: oci.ClassifyManifest(m).String(), ArtifactType: m.EffectiveArtifactType(), Size: m.Descriptor.Size,
		Annotations: m.Annotations, Entries: entries(m),
	}
	if m.Subject != nil {
		out.Subject = m.Subject.Digest.String()
	}
	out.Created, _ = src.Client.Created(ctx, repo, m)
	out.Created = out.Created.UTC()
	a, err := src.Client.Attachments(ctx, repo, m.Descriptor)
	if err != nil {
		out.Warning = "attachments: " + err.Error()
	}
	out.Signatures, out.Attached = a.Signatures, attachedLabels(a)
	// Unlike a whole tag list, one manifest is no burden on Docker Hub's
	// pull rate limit, so its signatures are verified there too.
	out.Verification = verify(ctx, src, repo, m.Descriptor, a)
	return out, nil
}

func entries(m *oci.Manifest) []Entry {
	out := []Entry{}
	add := func(name string, d ocispec.Descriptor, k oci.Kind) {
		e := Entry{Name: name, Digest: d.Digest.String(), MediaType: d.MediaType, Size: d.Size, Annotations: d.Annotations}
		if k != oci.KindUnknown {
			e.Kind = k.String()
		}
		a := d.Annotations
		e.Title = cmp.Or(a[ocispec.AnnotationTitle], a[oci.AnnotationPredicateType], a[oci.AnnotationInTotoPredicateType], a[oci.AnnotationSigstorePredicateType])
		out = append(out, e)
	}
	if m.IsIndex() {
		for _, d := range m.Manifests {
			name := cmp.Or(oci.PlatformString(d.Platform), "-")
			if d.Annotations[oci.AnnotationDockerReferenceType] == "attestation-manifest" {
				name = "attestation"
			}
			add(name, d, oci.ClassifyDescriptor(d))
		}
		return out
	}
	if m.Config != nil {
		add("config", *m.Config, oci.ClassifyMediaType(m.Config.MediaType))
	}
	for i, l := range m.Layers {
		add(fmt.Sprintf("layer %d", i+1), l, oci.ClassifyMediaType(l.MediaType))
	}
	return out
}
