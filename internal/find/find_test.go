package find

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/registry/remote/auth"

	"github.com/beagle-oci/beagle/internal/content"
	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

func TestParseQuery(t *testing.T) {
	for in, want := range map[string]Query{
		"xz-utils":         {Name: "xz-utils"},
		"OpenSSL@3.0":      {Name: "openssl", Version: "3.0"},
		"@babel/core":      {Name: "@babel/core"},
		"@babel/core@7.24": {Name: "@babel/core", Version: "7.24"},
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14?type=jar": {PURL: "pkg:maven/org.apache.logging.log4j/log4j-core", Version: "2.14"},
		"pkg:deb/debian/":  {PURL: "pkg:deb/debian/"},
		" pkg:npm/lodash ": {PURL: "pkg:npm/lodash"},
	} {
		if got, err := ParseQuery(in); err != nil || got != want {
			t.Errorf("%q: %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", " ", "a b", "xz@", "pkg:", "pkg:npm/x@"} {
		if q, err := ParseQuery(in); !errors.Is(err, ErrNoQuery) {
			t.Errorf("%q: %+v, %v", in, q, err)
		}
	}
	if q, _ := ParseQuery("pkg:npm/lodash@4"); q.String() != "pkg:npm/lodash@4" {
		t.Errorf("String: %q", q)
	}
}

func TestMatches(t *testing.T) {
	xz := content.Package{Name: "xz-utils", Version: "5.6.0-0.2", PURL: "pkg:deb/debian/xz-utils@5.6.0-0.2?arch=amd64"}
	for in, want := range map[string]bool{
		"xz":                          true,
		"XZ-UTILS":                    true,
		"liblzma":                     false,
		"xz-utils@5.6":                true,
		"xz-utils@5.6.0":              true,
		"xz-utils@5.6.0-0.2":          true,
		"xz-utils@5":                  true,
		"xz-utils@5.60":               false,
		"xz-utils@5.6.1":              false,
		"pkg:deb/debian/xz-utils":     true,
		"pkg:deb/debian/":             true,
		"pkg:deb/ubuntu/xz-utils":     false,
		"pkg:deb/debian/xz-utils@5.6": true,
		"pkg:deb/debian/xz-utils@5.4": false,
		"pkg:rpm/xz-utils":            false,
	} {
		q, err := ParseQuery(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := q.Matches(xz); got != want {
			t.Errorf("%q: %v", in, got)
		}
	}
	// Versions come from the purl if the SBOM has none; epochs and v
	// prefixes do not count.
	q, _ := ParseQuery("pkg:npm/lodash@4.17")
	if !q.Matches(content.Package{Name: "lodash", PURL: "pkg:npm/lodash@4.17.21"}) {
		t.Error("version from the purl")
	}
	q, _ = ParseQuery("xz-utils@5.6")
	if !q.Matches(content.Package{Name: "xz-utils", Version: "1:5.6.0"}) || !q.Matches(content.Package{Name: "xz-utils", Version: "v5.6.0"}) {
		t.Error("epoch or v prefix")
	}
	if q.Matches(content.Package{Name: "xz-utils", PURL: "pkg:deb/debian/xz-utils"}) {
		t.Error("no version matches")
	}
}

func TestSelectTags(t *testing.T) {
	tags := []string{"latest", "v1.0.0", "sha256-" + strings.Repeat("a", 64) + ".sig", "v1.10.0", "v1.2.0", "main"}
	if got := SelectTags(tags, 3); !slices.Equal(got, []string{"v1.10.0", "v1.2.0", "v1.0.0"}) {
		t.Errorf("3: %q", got)
	}
	if got := SelectTags(tags, 0); !slices.Equal(got, []string{"v1.10.0", "v1.2.0", "v1.0.0", "latest", "main"}) {
		t.Errorf("all: %q", got)
	}
	if got := SelectTags(tags[:1], 3); !slices.Equal(got, []string{"latest"}) {
		t.Errorf("one: %q", got)
	}
}

// spdx is an SPDX SBOM of packages given as name, version, purl.
func spdx(pkgs ...[3]string) string {
	type ref struct {
		Category string `json:"referenceCategory"`
		Type     string `json:"referenceType"`
		Locator  string `json:"referenceLocator"`
	}
	type pkg struct {
		Name    string `json:"name"`
		Version string `json:"versionInfo"`
		License string `json:"licenseConcluded"`
		Refs    []ref  `json:"externalRefs"`
	}
	doc := struct {
		Version  string `json:"spdxVersion"`
		Name     string `json:"name"`
		Packages []pkg  `json:"packages"`
	}{Version: "SPDX-2.3", Name: "test"}
	for _, p := range pkgs {
		doc.Packages = append(doc.Packages, pkg{Name: p[0], Version: p[1], License: "MIT", Refs: []ref{{"PACKAGE-MANAGER", "purl", p[2]}}})
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

func cyclonedx(name, version, purl string) string {
	return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":%q,"version":%q,"purl":%q}]}`, name, version, purl)
}

// pushBuildKitIndex pushes an index with a linux/amd64 image and the
// attestation manifest BuildKit adds for it, with an SPDX statement and a
// provenance statement that is no SBOM.
func pushBuildKitIndex(r *ocitest.Registry, repo, tag string, sbom string) ocispec.Descriptor {
	img := ocitest.PushImage(r, repo, "", ocitest.Layer(true, ocitest.File{Name: "a", Body: tag}))
	statement := func(pt, predicate string) string {
		return fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":%q,"subject":[{"name":"x","digest":{"sha256":"%s"}}],"predicate":%s}`, pt, img.Digest.Encoded(), predicate)
	}
	layer := func(pt, predicate string) ocispec.Descriptor {
		d := r.PushBlob(repo, "application/vnd.in-toto+json", []byte(statement(pt, predicate)))
		d.Annotations = map[string]string{oci.AnnotationInTotoPredicateType: pt}
		return d
	}
	att := ocispec.Manifest{
		MediaType: ocispec.MediaTypeImageManifest,
		Config:    r.PushBlob(repo, "application/vnd.oci.image.config.v1+json", []byte(`{"architecture":"unknown","os":"unknown"}`)),
		Layers: []ocispec.Descriptor{
			layer("https://spdx.dev/Document", sbom),
			layer("https://slsa.dev/provenance/v0.2", `{"builder":{"id":"x"}}`),
		},
	}
	att.SchemaVersion = 2
	attDesc := r.PushManifest(repo, "", ocispec.MediaTypeImageManifest, att)
	attDesc.Platform = &ocispec.Platform{Architecture: "unknown", OS: "unknown"}
	attDesc.Annotations = map[string]string{oci.AnnotationDockerReferenceType: "attestation-manifest", oci.AnnotationDockerReferenceDigest: img.Digest.String()}
	img.Platform = &ocispec.Platform{Architecture: "amd64", OS: "linux"}
	idx := ocispec.Index{MediaType: ocispec.MediaTypeImageIndex, Manifests: []ocispec.Descriptor{img, attDesc}}
	idx.SchemaVersion = 2
	return r.PushManifest(repo, tag, ocispec.MediaTypeImageIndex, idx)
}

func registry(t *testing.T) (*oci.Client, *ocitest.Registry) {
	t.Helper()
	r := ocitest.New()
	const repo = "team-a/api"
	pushImage := func(tag string) ocispec.Descriptor {
		return ocitest.PushImage(r, repo, tag, ocitest.Layer(true, ocitest.File{Name: "a", Body: tag}))
	}
	v12 := pushImage("v1.2.0")
	r.Tag(repo, "latest", v12.Digest)
	ocitest.PushArtifact(r, repo, v12, "application/spdx+json", nil, "application/spdx+json",
		spdx([3]string{"xz-utils", "5.6.0-0.2", "pkg:deb/debian/xz-utils@5.6.0-0.2?arch=amd64"}, [3]string{"openssl", "3.0.13", "pkg:deb/debian/openssl@3.0.13"}))
	// A signature is no SBOM, even though it is attached.
	ocitest.PushArtifact(r, repo, v12, "application/vnd.dev.sigstore.bundle.v0.3+json",
		map[string]string{oci.AnnotationSigstorePredicateType: oci.PredicateCosignSign}, "application/vnd.dev.sigstore.bundle.v0.3+json", `{}`)
	v11 := pushImage("v1.1.0")
	ocitest.PushArtifact(r, repo, v11, "application/vnd.cyclonedx+json", nil, "application/vnd.cyclonedx+json", cyclonedx("xz-utils", "5.4.1", "pkg:deb/debian/xz-utils@5.4.1"))
	pushBuildKitIndex(r, repo, "v1.0.0", spdx([3]string{"xz-utils", "5.2.5", "pkg:deb/debian/xz-utils@5.2.5"}))
	pushImage("v0.9.0") // no SBOM

	web := ocitest.PushImage(r, "team-b/web", "latest", ocitest.Layer(true, ocitest.File{Name: "b", Body: "web"}))
	ocitest.PushArtifact(r, "team-b/web", web, "application/vnd.cyclonedx+json", nil, "application/vnd.cyclonedx+json", cyclonedx("openssl", "3.3.1", "pkg:apk/alpine/openssl@3.3.1"))

	c, err := oci.New(r.Start(t), oci.Options{
		PlainHTTP:  true,
		Credential: func(context.Context, string) (auth.Credential, error) { return auth.EmptyCredential, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, r
}

// run searches repos for query and waits for the end.
func run(t *testing.T, o Options, query string, repos ...string) ([]Result, Progress, error) {
	t.Helper()
	q, err := ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	o.Query, o.MaxSize = q, 1<<20
	o.Repositories = func(context.Context) ([]string, error) { return repos, nil }
	s := Start(t.Context(), o)
	deadline := time.Now().Add(20 * time.Second)
	for {
		results, p, done, err := s.Since(0)
		if done {
			slices.SortFunc(results, func(a, b Result) int {
				return strings.Compare(a.Repository+" "+a.Tag+" "+a.Package.Name, b.Repository+" "+b.Tag+" "+b.Package.Name)
			})
			return results, p, err
		}
		if time.Now().After(deadline) {
			t.Fatal("search does not end")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func rows(results []Result) []string {
	var out []string
	for _, r := range results {
		out = append(out, fmt.Sprintf("%s:%s %s %s %s", r.Repository, r.Tag, r.Platform, r.Package.Name, r.Package.Version))
	}
	return out
}

func TestSearch(t *testing.T) {
	c, _ := registry(t)
	cache := NewCache()
	o := Options{Client: c, Tags: 3, Cache: cache}

	results, p, err := run(t, o, "xz-utils", "team-a/api", "team-b/web")
	want := []string{
		"team-a/api:v1.0.0 linux/amd64 xz-utils 5.2.5",
		"team-a/api:v1.1.0  xz-utils 5.4.1",
		"team-a/api:v1.2.0  xz-utils 5.6.0-0.2",
	}
	if err != nil || !slices.Equal(rows(results), want) {
		t.Fatalf("xz-utils: %v\n%s", err, strings.Join(rows(results), "\n"))
	}
	if p.Repositories != 2 || p.Searched != 2 || p.Tags != 4 || p.SBOMs != 4 || p.Errors != 0 {
		t.Errorf("progress: %+v", p)
	}
	r := results[0]
	if r.Subject == "" || r.SBOM.Digest == "" || r.Layer.Digest == "" || r.Package.PURL != "pkg:deb/debian/xz-utils@5.2.5" {
		t.Errorf("result: %+v", r)
	}
	if results[2].Package.License != "MIT" || results[2].Package.Type != "deb" {
		t.Errorf("package: %+v", results[2].Package)
	}

	// All tags: latest is the same image as v1.2.0, v0.9.0 has no SBOM.
	o.Tags = 0
	results, p, _ = run(t, o, "xz-utils@5.6", "team-a/api", "team-b/web")
	if got := rows(results); !slices.Equal(got, []string{"team-a/api:latest  xz-utils 5.6.0-0.2", "team-a/api:v1.2.0  xz-utils 5.6.0-0.2"}) || p.Tags != 6 {
		t.Errorf("all tags: %+v\n%s", p, strings.Join(got, "\n"))
	}
	results, _, _ = run(t, o, "pkg:deb/debian/xz-utils@5.4", "team-a/api")
	if got := rows(results); !slices.Equal(got, []string{"team-a/api:v1.1.0  xz-utils 5.4.1"}) {
		t.Errorf("purl: %q", got)
	}
	results, _, _ = run(t, o, "openssl", "team-a/api", "team-b/web")
	if got := rows(results); len(got) != 3 || got[2] != "team-b/web:latest  openssl 3.3.1" {
		t.Errorf("openssl: %q", got)
	}

	// Repositories that cannot be read count as errors; the rest is searched.
	results, p, err = run(t, o, "xz-utils", "missing/repo", "team-a/api")
	if err != nil || len(results) != 4 || p.Errors != 1 || !strings.Contains(fmt.Sprint(p.LastError), "missing/repo") {
		t.Errorf("missing repository: %v %+v", err, p)
	}
}

func TestSearchFailsAndStops(t *testing.T) {
	c, _ := registry(t)
	q, _ := ParseQuery("xz")
	failing := errors.New("no catalog")
	s := Start(t.Context(), Options{Client: c, Query: q, Repositories: func(context.Context) ([]string, error) { return nil, failing }})
	for {
		if _, _, done, err := s.Since(0); done {
			if !errors.Is(err, failing) {
				t.Errorf("err: %v", err)
			}
			break
		}
		time.Sleep(time.Millisecond)
	}

	started := make(chan struct{})
	s = Start(t.Context(), Options{Client: c, Query: q, Repositories: func(ctx context.Context) ([]string, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	<-started
	s.Stop()
	for {
		if _, _, done, err := s.Since(0); done {
			if !errors.Is(err, context.Canceled) {
				t.Errorf("stopped: %v", err)
			}
			break
		}
		time.Sleep(time.Millisecond)
	}
}
