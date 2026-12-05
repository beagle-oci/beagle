package sigverify

import (
	"context"
	"crypto/x509/pkix"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/sigverify/sigtest"
)

// Notation needs C, ST and O in trusted identities.
var release = pkix.Name{CommonName: "release", Organization: []string{"beagle.example"}, Province: []string{"WA"}, Country: []string{"US"}}

func newNotation(t *testing.T, name string, subject pkix.Name) *sigtest.Notation {
	t.Helper()
	n, err := sigtest.NewNotation(name, subject)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// notationRegistry holds an image manifest and Notation signatures of it.
type notationRegistry struct {
	*fakeRegistry
	image ocispec.Descriptor
}

func newNotationRegistry() *notationRegistry {
	f := &fakeRegistry{manifests: map[string]*oci.Manifest{}, blobs: map[digest.Digest][]byte{}}
	raw := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`)
	image := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromBytes(raw), Size: int64(len(raw))}
	f.manifests[image.Digest.String()] = &oci.Manifest{Descriptor: image, Raw: raw, MediaType: image.MediaType}
	return &notationRegistry{fakeRegistry: f, image: image}
}

// sign pushes a signature of target by n as signature manifest ref;
// withSubject sets the referrer's subject.
func (r *notationRegistry) sign(t *testing.T, ref string, n *sigtest.Notation, target ocispec.Descriptor, withSubject bool) oci.SignatureRef {
	t.Helper()
	sig, err := n.Sign(target)
	if err != nil {
		t.Fatal(err)
	}
	m := &oci.Manifest{Layers: []ocispec.Descriptor{r.layer(MediaTypeJWS, sig, nil)}}
	if withSubject {
		m.Subject = &r.image
	}
	r.manifests[ref] = m
	return oci.SignatureRef{Format: oci.FormatNotation, Descriptor: ocispec.Descriptor{Digest: digest.Digest(ref)}}
}

func writeNotationConfig(t *testing.T, policies []sigtest.TrustPolicy, cas ...*sigtest.Notation) string {
	t.Helper()
	dir := t.TempDir()
	if err := sigtest.WriteNotationConfig(dir, policies, cas...); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestNotation(t *testing.T) {
	ca := newNotation(t, "beagle", release)
	rogue := newNotation(t, "rogue", release)
	nightly := release
	nightly.CommonName = "nightly"
	other := newNotation(t, "other", nightly)
	dir := writeNotationConfig(t, []sigtest.TrustPolicy{
		{Name: "apps", RegistryScopes: []string{"registry.example/apps/web"}, Level: "strict", Stores: []string{"ca:beagle", "ca:other"},
			TrustedIdentities: []string{"x509.subject: C=US, ST=WA, O=beagle.example, CN=release"}},
		{Name: "audit", RegistryScopes: []string{"registry.example/apps/audit"}, Level: "audit", Stores: []string{"ca:beagle"}},
		{Name: "skip", RegistryScopes: []string{"registry.example/apps/skip"}, Level: "skip"},
	}, ca, other)
	n, err := LoadNotation(dir, "registry.example")
	if err != nil {
		t.Fatal(err)
	}
	if got := n.Source(); got != "Notation trust policy (3 policies)" {
		t.Errorf("source %q", got)
	}
	v := New(nil, WithNotation(n))
	r := newNotationRegistry()
	ctx := context.Background()

	good := r.sign(t, "sha256:good", ca, r.image, true)
	noSubject := r.sign(t, "sha256:nosubject", ca, r.image, false)
	untrusted := r.sign(t, "sha256:rogue", rogue, r.image, true)
	identity := r.sign(t, "sha256:nightly", other, r.image, true)
	elsewhere := r.image
	elsewhere.Digest = digest.FromString("another image")
	wrong := r.sign(t, "sha256:wrong", ca, elsewhere, true)
	r.manifests["sha256:empty"] = &oci.Manifest{Layers: []ocispec.Descriptor{r.layer("application/octet-stream", []byte("x"), nil)}}
	empty := oci.SignatureRef{Format: oci.FormatNotation, Descriptor: ocispec.Descriptor{Digest: "sha256:empty"}}
	missing := oci.SignatureRef{Format: oci.FormatNotation, Descriptor: ocispec.Descriptor{Digest: "sha256:missing"}}

	for _, c := range []struct {
		name, repo string
		ref        oci.SignatureRef
		want       Status
		reason     string
	}{
		{"verified", "apps/web", good, Verified, ""},
		{"subject from the registry", "apps/web", noSubject, Verified, ""},
		{"unknown CA", "apps/web", untrusted, Untrusted, ""},
		{"other identity", "apps/web", identity, Untrusted, ""},
		{"other artifact", "apps/web", wrong, Invalid, "signs another artifact"},
		{"audit", "apps/audit", untrusted, Untrusted, ""},
		{"audit trusted", "apps/audit", good, Verified, ""},
		{"skip", "apps/skip", good, Unverified, "skips verification"},
		{"no policy", "other/app", good, Unverified, "no Notation trust policy applies to registry.example/other/app"},
		{"no envelope", "apps/web", empty, Invalid, "no JWS or COSE envelope"},
		{"missing", "apps/web", missing, Unverified, "cannot fetch signature"},
	} {
		got := v.Signature(ctx, r, c.repo, r.image.Digest, c.ref)
		if got.Status != c.want || !strings.Contains(got.Reason, c.reason) {
			t.Errorf("%s: %v %q, want %v %q", c.name, got.Status, got.Reason, c.want, c.reason)
		}
		if got.Format != oci.FormatNotation {
			t.Errorf("%s: format %q", c.name, got.Format)
		}
		if c.want == Verified && (got.Signer != "CN=release,O=beagle.example,ST=WA,C=US" || got.Issuer != "CN=beagle CA,O=beagle.example" || got.Time.IsZero()) {
			t.Errorf("%s: signer %q issuer %q time %v", c.name, got.Signer, got.Issuer, got.Time)
		}
		if c.want == Untrusted && c.name == "other identity" && (!strings.Contains(got.Expected, "Notation policy apps") || !strings.Contains(got.Expected, "CN=release")) {
			t.Errorf("%s: expected %q", c.name, got.Expected)
		}
	}

	// The subject manifest is needed without a referrer subject.
	delete(r.manifests, r.image.Digest.String())
	if got := v.Signature(ctx, r, "apps/web", r.image.Digest, noSubject); got.Status != Unverified || !strings.Contains(got.Reason, "cannot fetch the signed manifest") {
		t.Errorf("subject unknown: %v %q", got.Status, got.Reason)
	}
	r.err = errors.New("network down")
	if got := v.Signature(ctx, r, "apps/web", r.image.Digest, good); got.Status != Unverified || !strings.Contains(got.Reason, "network down") {
		t.Errorf("blob error: %v %q", got.Status, got.Reason)
	}

	// Without a trust policy Notation signatures stay unverified.
	if got := New(nil).Signature(ctx, r, "apps/web", r.image.Digest, good); got.Status != Unverified || !strings.Contains(got.Reason, "no Notation trust policy") {
		t.Errorf("without notation: %v %q", got.Status, got.Reason)
	}
}

func TestNotationRepositoryPolicy(t *testing.T) {
	ca := newNotation(t, "beagle", release)
	dir := writeNotationConfig(t, []sigtest.TrustPolicy{{Name: "all", RegistryScopes: []string{"*"}, Level: "strict", Stores: []string{"ca:beagle"}}}, ca)
	n, err := LoadNotation(dir, "localhost:5000")
	if err != nil {
		t.Fatal(err)
	}
	if got := n.Source(); got != "Notation trust policy all" {
		t.Errorf("source %q", got)
	}
	v := New(nil, WithNotation(n), WithRepositoryPolicy(func(string) bool { return true }))
	if !strings.HasSuffix(v.Source(), "; Notation trust policy all") {
		t.Errorf("source %q", v.Source())
	}
	r := newNotationRegistry()
	ref := r.sign(t, "sha256:good", ca, r.image, true)
	if got := v.Signature(context.Background(), r, "any/repo", r.image.Digest, ref); got.Status != Verified {
		t.Errorf("repository policies keep Notation: %v %q", got.Status, got.Reason)
	}
}

func TestLoadNotation(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadNotation(dir, "r"); !errors.Is(err, ErrNoTrustPolicy) {
		t.Errorf("empty dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "trustpolicy.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNotation(dir, "r"); err == nil || errors.Is(err, ErrNoTrustPolicy) {
		t.Errorf("broken JSON: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "trustpolicy.json"), []byte(`{"version":"1.0","trustPolicies":[{"name":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNotation(dir, "r"); err == nil {
		t.Error("an invalid policy should fail")
	}
	// trustpolicy.oci.json wins over trustpolicy.json, like in notation.
	ca := newNotation(t, "beagle", release)
	if err := sigtest.WriteNotationConfig(dir, []sigtest.TrustPolicy{{Name: "oci", RegistryScopes: []string{"*"}, Level: "strict", Stores: []string{"ca:beagle"}}}, ca); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "trustpolicy.json"), filepath.Join(dir, "trustpolicy.oci.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "trustpolicy.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := LoadNotation(dir, "r")
	if err != nil || n.Source() != "Notation trust policy oci" {
		t.Errorf("trustpolicy.oci.json: %v", err)
	}
	if DefaultNotationDir() == "" {
		t.Error("no default notation dir")
	}
}
