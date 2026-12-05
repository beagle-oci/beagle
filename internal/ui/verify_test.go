package ui

import (
	"crypto/x509/pkix"
	"strings"
	"sync"
	"testing"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
	"github.com/beagle-oci/beagle/internal/sigverify"
	"github.com/beagle-oci/beagle/internal/sigverify/sigtest"
)

const (
	signedRepo = "signed/app"
	alice      = "alice@example.com"
	issuer     = "https://issuer.example"
	bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"
)

func newSigstore(t *testing.T) *sigtest.Sigstore {
	t.Helper()
	s, err := sigtest.New()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// must fails the test on error: must(t)(f()).
func must(t *testing.T) func([]byte, error) []byte {
	return func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
}

// notationCA signs the notation image of signedRegistry.
var notationCA = sync.OnceValues(func() (*sigtest.Notation, error) {
	return sigtest.NewNotation("beagle", pkix.Name{CommonName: "release", Organization: []string{"beagle.example"}, Province: []string{"WA"}, Country: []string{"US"}})
})

// withNotation verifies like sigverify.New(s.Material()) plus Notation
// signatures from notationCA.
func withNotation(t *testing.T, s *sigtest.Sigstore) *sigverify.Verifier {
	t.Helper()
	ca, err := notationCA()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	policy := []sigtest.TrustPolicy{{Name: "beagle", RegistryScopes: []string{"*"}, Level: "strict", Stores: []string{"ca:beagle"}}}
	if err := sigtest.WriteNotationConfig(dir, policy, ca); err != nil {
		t.Fatal(err)
	}
	n, err := sigverify.LoadNotation(dir, "registry.example")
	if err != nil {
		t.Fatal(err)
	}
	return sigverify.New(s.Material(), sigverify.WithNotation(n))
}

// bundleAnn are the annotations cosign v3 puts on signature bundles.
var bundleAnn = map[string]string{
	oci.AnnotationSigstoreContent:       "dsse-envelope",
	oci.AnnotationSigstorePredicateType: oci.PredicateCosignSign,
}

// pushImage pushes a small image to signed/app.
func pushImage(r *ocitest.Registry, tag string) ocispec.Descriptor {
	cfg := r.PushBlob(signedRepo, ocispec.MediaTypeImageConfig, []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers"}}`))
	layer := r.PushBlob(signedRepo, ocispec.MediaTypeImageLayerGzip, []byte("layer-"+tag))
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{layer}}
	m.SchemaVersion = 2
	return r.PushManifest(signedRepo, tag, ocispec.MediaTypeImageManifest, m)
}

// signedRegistry adds signed/app with images signed in different ways:
// good (cosign v3 bundle), legacy (cosign .sig tag), bad (signed by another
// Sigstore instance), notation and unsigned.
func signedRegistry(t *testing.T) (*ocitest.Registry, *sigtest.Sigstore) {
	t.Helper()
	r := ocitest.New()
	ocitest.Seed(r)
	s, other := newSigstore(t), newSigstore(t)
	image := func(tag string) ocispec.Descriptor { return pushImage(r, tag) }

	good := image("good")
	ocitest.PushArtifact(r, signedRepo, good, bundleType, bundleAnn, bundleType, string(must(t)(s.SignImage(good.Digest, alice, issuer))))

	bad := image("bad")
	ocitest.PushArtifact(r, signedRepo, bad, bundleType, bundleAnn, bundleType, string(must(t)(other.SignImage(bad.Digest, alice, issuer))))

	legacy := image("legacy")
	payload, ann, err := s.SignLegacy(legacy.Digest, alice, issuer)
	if err != nil {
		t.Fatal(err)
	}
	layer := r.PushBlob(signedRepo, sigverify.MediaTypeSimpleSigning, payload)
	layer.Annotations = ann
	cfg := r.PushBlob(signedRepo, ocispec.MediaTypeImageConfig, []byte(`{}`))
	sig := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{layer}}
	sig.SchemaVersion = 2
	r.PushManifest(signedRepo, strings.Replace(legacy.Digest.String(), ":", "-", 1)+".sig", ocispec.MediaTypeImageManifest, sig)

	notation := image("notation")
	ca, err := notationCA()
	if err != nil {
		t.Fatal(err)
	}
	ocitest.PushArtifact(r, signedRepo, notation, "application/vnd.cncf.notary.signature", nil, sigverify.MediaTypeJWS, string(must(t)(ca.Sign(notation))))

	image("unsigned")
	return r, s
}

func TestSignatureVerificationInTagList(t *testing.T) {
	r, s := signedRegistry(t)
	h := newHarness(t, r, Options{Repository: signedRepo, Verifier: sigverify.New(s.Material())})

	screen := h.expect("tags", "Signatures:", "verified via custom trusted root")
	for tag, want := range map[string]string{
		"good":     "✓ cosign",
		"legacy":   "✓ cosign",
		"bad":      "✗ cosign",
		"notation": "? notation",
	} {
		if r := row(t, screen, "│ "+tag+" "); !strings.Contains(r, want) {
			t.Errorf("row %q lacks %q", r, want)
		}
	}
	if r := row(t, screen, "│ unsigned "); strings.ContainsAny(r, "✓✗?•") {
		t.Errorf("unsigned row shows a signature: %q", r)
	}

	h = newHarness(t, r, Options{Repository: signedRepo, Verifier: withNotation(t, s)})
	screen = h.expect("tags with notation", "Notation trust policy beagle")
	if r := row(t, screen, "│ notation "); !strings.Contains(r, "✓ notation") {
		t.Errorf("notation row %q", r)
	}
}

func TestSignatureVerificationInManifestView(t *testing.T) {
	r, s := signedRegistry(t)
	opts := Options{Repository: signedRepo, Verifier: sigverify.New(s.Material())}

	for _, c := range []struct {
		ref  string
		want []string
	}{
		{"good", []string{"Signatures:", "✓ verified (cosign)", "Signed by:", alice, issuer, "Logged:", "log index"}},
		{"legacy", []string{"Signatures:", "✓ verified (cosign)", alice}},
		{"bad", []string{"Signatures:", "✗ invalid:"}},
		{"notation", []string{"Signatures:", "? not verified: no Notation trust policy"}},
		{"unsigned", []string{"Signatures:", "none"}},
	} {
		t.Run(c.ref, func(t *testing.T) {
			opts.Reference = c.ref
			h := newHarness(t, r, opts)
			h.expect(c.ref, c.want...)
		})
	}

	h := newHarness(t, r, Options{Repository: signedRepo, Reference: "notation", Verifier: withNotation(t, s)})
	h.expect("notation verified", "Signatures:", "✓ verified (notation)", "Signed by:", "CN=release,O=beagle.example,ST=WA,C=US", "CN=beagle CA", "Signed at:")

	// From the referrer tree into the signature itself.
	opts.Reference = "good"
	h = newHarness(t, r, opts)
	h.key("r")
	h.expect("referrers", "referrers(signed/app:good)", "signature")
	h.key("down", "enter")
	h.expect("signature", "Verification:", "✓ verified (cosign)", alice)

	// The cosign legacy tag knows its subject from its name.
	h.key("esc", "esc", "esc", "a")
	screen := h.expect("tags", "tags(signed/app)")
	sigTag := ""
	for _, line := range strings.Split(screen, "\n") {
		if strings.Contains(line, ".sig") {
			sigTag = line
		}
	}
	if sigTag == "" {
		t.Fatalf("no legacy signature tag:\n%s", screen)
	}
}

func TestVerificationOfLegacyTagAndNotation(t *testing.T) {
	r, s := signedRegistry(t)
	v := sigverify.New(s.Material())

	// Find the digests via the tag list of a harness without verification.
	h := newHarness(t, r, Options{Repository: signedRepo})
	screen := h.expect("tags", "not verified (--no-verify)", "• cosign")
	if strings.ContainsAny(row(t, screen, "│ good "), "✓✗") {
		t.Fatal("without a verifier nothing is verified")
	}

	// Open the legacy .sig manifest by tag: its name tells the subject.
	legacy := r.Resolve(t, signedRepo, "legacy")
	sigTag := strings.Replace(legacy.String(), ":", "-", 1) + ".sig"
	h = newHarness(t, r, Options{Repository: signedRepo, Reference: sigTag, Verifier: v})
	h.expect("legacy-sig", "Verification:", "✓ verified (cosign)", alice)

	// A notation signature without a trust policy is not verifiable.
	notation := r.Resolve(t, signedRepo, "notation")
	h = newHarness(t, r, Options{Repository: signedRepo, Reference: "notation", Verifier: v})
	h.key("r")
	h.expect("notation-referrers", "notary")
	h.key("down", "enter")
	h.expect("notation-sig", "Verification:", "? not verified: no Notation trust policy", notation.Encoded()[:12])

	// With one, the signature checks out.
	h = newHarness(t, r, Options{Repository: signedRepo, Reference: "notation", Verifier: withNotation(t, s)})
	h.key("r")
	h.expect("notation-referrers", "notary")
	h.key("down", "enter")
	h.expect("notation-sig verified", "Verification:", "✓ verified (notation)", "CN=release")
}

func TestAttestationVerification(t *testing.T) {
	r, s := signedRegistry(t)
	good := r.Resolve(t, signedRepo, "good")
	att := must(t)(s.Attest(good, "https://slsa.dev/provenance/v1", alice, issuer))
	d := ocitest.PushArtifact(r, signedRepo, ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: good}, bundleType,
		map[string]string{oci.AnnotationSigstoreContent: "dsse-envelope", oci.AnnotationSigstorePredicateType: "https://slsa.dev/provenance/v1"},
		bundleType, string(att))

	h := newHarness(t, r, Options{Repository: signedRepo, Reference: d.Digest.String(), Verifier: sigverify.New(s.Material())})
	h.expect("attestation", "Kind:", "attestation", "Verification:", "✓ verified (cosign, https://slsa.dev/provenance/v1)")

	// The attestation is no signature: the tag stays verified by its real one.
	h = newHarness(t, r, Options{Repository: signedRepo, Verifier: sigverify.New(s.Material())})
	if row := row(t, h.expect("tags", "good"), "│ good "); !strings.Contains(row, "✓ cosign") || !strings.Contains(row, "att") {
		t.Fatalf("good row = %q", row)
	}
}

func TestVerificationFields(t *testing.T) {
	var none *verification
	if none.fields() != nil {
		t.Error("nil verification should render nothing")
	}
	loading := &verification{label: "Signatures", state: stateLoading}
	if f := loading.fields(); len(f) != 1 || f[0].value != "… verifying" {
		t.Errorf("loading = %+v", f)
	}
	ci := &verification{label: "Signatures", state: stateDone, result: sigverify.Result{
		Status: sigverify.Verified, Format: oci.FormatCosign, LogIndex: -1,
		Signer:           "https://github.com/beagle-oci/beagle/.github/workflows/release.yml@refs/tags/v1.0.0",
		Issuer:           "https://token.actions.githubusercontent.com",
		SourceRepository: "https://github.com/beagle-oci/beagle",
		SourceRevision:   "0123456789abcdef0123",
	}}
	got := ci.fields()
	if len(got) != 3 || got[2].label != "Source" || got[2].value != "https://github.com/beagle-oci/beagle @ 0123456789ab" {
		t.Errorf("CI identity = %+v", got)
	}
	notation := &verification{label: "Verification", state: stateDone, result: sigverify.Result{
		Status: sigverify.Untrusted, Format: oci.FormatNotation, LogIndex: -1,
		Signer: "CN=release", Issuer: "CN=other CA", Expected: "Notation policy apps (any identity, trust stores ca:beagle)",
	}}
	got = notation.fields()
	if len(got) != 3 || !strings.Contains(got[0].value, "not trusted by the Notation trust policy") || got[1].value != "CN=release  (CN=other CA)" || got[2].label != "Expected" {
		t.Errorf("untrusted Notation signature = %+v", got)
	}
}

func TestSignatureVerificationInReferrerTree(t *testing.T) {
	r, s := signedRegistry(t)
	opts := Options{Repository: signedRepo, Verifier: sigverify.New(s.Material())}

	for ref, want := range map[string]string{"good": "✓", "legacy": "✓", "bad": "✗", "notation": "?"} {
		t.Run(ref, func(t *testing.T) {
			opts.Reference = ref
			h := newHarness(t, r, opts)
			h.key("r")
			screen := h.expect("referrers", "VERIFIED", "signature")
			line := row(t, screen, " signature ")
			if !strings.Contains(line, " "+want+" ") {
				t.Fatalf("signature row %q lacks %q", line, want)
			}
		})
	}

	h := newHarness(t, r, Options{Repository: signedRepo, Reference: "notation", Verifier: withNotation(t, s)})
	h.key("r")
	if line := row(t, h.expect("referrers with notation", "VERIFIED", "signature"), " signature "); !strings.Contains(line, " ✓ ") {
		t.Fatalf("notation signature row %q", line)
	}

	// Without verification there is no VERIFIED column.
	opts.Verifier, opts.Reference = nil, "good"
	h = newHarness(t, r, opts)
	h.key("r")
	if screen := h.expect("referrers-off", "signature"); strings.Contains(screen, "VERIFIED") {
		t.Fatalf("VERIFIED column without verification:\n%s", screen)
	}
}

func TestKeySignedVerification(t *testing.T) {
	r, s := signedRegistry(t)
	kp, err := sigtest.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	key, err := sigverify.ParseKey("cosign.pub", kp.PublicPEM)
	if err != nil {
		t.Fatal(err)
	}
	keyed := pushImage(r, "keyed")
	ocitest.PushArtifact(r, signedRepo, keyed, bundleType, bundleAnn, bundleType, string(must(t)(s.SignImageWithKey(kp, keyed.Digest, true))))

	// Without the key the signature cannot be checked.
	h := newHarness(t, r, Options{Repository: signedRepo, Verifier: sigverify.New(s.Material())})
	if row := row(t, h.expect("no key", "keyed"), "│ keyed "); !strings.Contains(row, "? cosign") {
		t.Fatalf("keyed row without key = %q", row)
	}
	h = newHarness(t, r, Options{Repository: signedRepo, Reference: "keyed", Verifier: sigverify.New(s.Material())})
	h.expect("manifest without key", "? not verified: signed with a key; pass the public key with --key")

	v := sigverify.New(s.Material(), sigverify.WithKeys(key))
	h = newHarness(t, r, Options{Repository: signedRepo, Verifier: v})
	screen := h.expect("with key", "verified via custom trusted root, key cosign.pub")
	if row := row(t, screen, "│ keyed "); !strings.Contains(row, "✓ cosign") {
		t.Fatalf("keyed row with key = %q", row)
	}
	if row := row(t, screen, "│ good "); !strings.Contains(row, "✓ cosign") {
		t.Fatalf("keyless signatures still verify with keys configured: %q", row)
	}
	h = newHarness(t, r, Options{Repository: signedRepo, Reference: "keyed", Verifier: v})
	h.expect("manifest with key", "✓ verified (cosign)", "Signed by:", "key cosign.pub", "Logged:")

	// Not just images: a Helm chart signed with a key.
	chart := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: r.Resolve(t, "demo/chart", "0.1.0")}
	ocitest.PushArtifact(r, "demo/chart", chart, bundleType, bundleAnn, bundleType, string(must(t)(s.SignImageWithKey(kp, chart.Digest, true))))
	h = newHarness(t, r, Options{Repository: "demo/chart", Reference: "0.1.0", Verifier: v})
	h.expect("signed chart", "Kind:", "helm-chart", "Signatures:", "✓ verified (cosign)", "key cosign.pub")

	// The fixture's placeholder bundles do not verify.
	h = newHarness(t, r, Options{Repository: "demo/app", Reference: "v1.0.0", Verifier: v})
	h.expect("signed index with fake fixture signatures", "Signatures:", "✗ invalid")
}

func TestIdentityPolicyInUI(t *testing.T) {
	r, s := signedRegistry(t)
	identity := func(subject string) sigverify.Option {
		id, err := sigverify.NewIdentity(subject, "", issuer, "")
		if err != nil {
			t.Fatal(err)
		}
		return sigverify.WithIdentity(id)
	}

	// The expected signer: verified as before.
	h := newHarness(t, r, Options{Repository: signedRepo, Verifier: sigverify.New(s.Material(), identity(alice))})
	if row := row(t, h.expect("alice", "signer "+alice), "│ good "); !strings.Contains(row, "✓ cosign") {
		t.Fatalf("good row with alice expected = %q", row)
	}

	// Somebody else expected: valid, but untrusted.
	bob := sigverify.New(s.Material(), identity("bob@example.com"))
	h = newHarness(t, r, Options{Repository: signedRepo, Verifier: bob})
	screen := h.expect("bob", "signer bob@example.com")
	for tag, want := range map[string]string{"good": "! cosign", "legacy": "! cosign", "bad": "✗ cosign"} {
		if row := row(t, screen, "│ "+tag+" "); !strings.Contains(row, want) {
			t.Errorf("%s row = %q, want %q", tag, row, want)
		}
	}

	h = newHarness(t, r, Options{Repository: signedRepo, Reference: "good", Verifier: bob})
	h.expect("manifest", "! valid, but not the expected signer", "Signed by:", alice, "Expected:", "bob@example.com (https://issuer.example)")
	h.key("r")
	if line := row(t, h.expect("referrers", "VERIFIED"), " signature "); !strings.Contains(line, " ! ") {
		t.Fatalf("referrer row = %q", line)
	}
}
