package report

import (
	"bytes"
	"crypto/x509/pkix"
	"strings"
	"testing"

	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
	"github.com/beagle-oci/beagle/internal/sigverify"
	"github.com/beagle-oci/beagle/internal/sigverify/sigtest"
)

func identity(t *testing.T, signer string) sigverify.Identity {
	t.Helper()
	id, err := sigverify.NewIdentity(signer, "", "https://issuer.example", "")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestVerify(t *testing.T) {
	r, s, f := signedRegistry(t)
	bundleAnn := map[string]string{oci.AnnotationSigstoreContent: "dsse-envelope", oci.AnnotationSigstorePredicateType: oci.PredicateCosignSign}
	const bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	kp, err := sigtest.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyed := ocitest.PushImage(r, "signed/app", "keyed", ocitest.Layer(true, ocitest.File{Name: "a", Body: "3"}))
	bundle, err := s.SignImageWithKey(kp, keyed.Digest, true)
	if err != nil {
		t.Fatal(err)
	}
	ocitest.PushArtifact(r, "signed/app", keyed, bundleType, bundleAnn, bundleType, string(bundle))
	key, err := sigverify.ParseKey("cosign.pub", kp.PublicPEM)
	if err != nil {
		t.Fatal(err)
	}
	client := newClient(t, r)
	verify := func(v *sigverify.Verifier, repo, ref string) *VerifyResult {
		t.Helper()
		res, err := Verify(ctx, Source{Client: client, Verifier: v}, repo, ref)
		if err != nil {
			t.Fatalf("%s:%s: %v", repo, ref, err)
		}
		return res
	}

	// A valid keyless signature from anyone is not enough.
	res := verify(sigverify.New(s.Material()), "signed/app", "v1")
	if res.Verified || !strings.Contains(res.Reason, "signed by alice@example.com (https://issuer.example), but anyone can sign keyless") ||
		res.Trust != "custom trusted root" || !strings.HasPrefix(res.Digest, "sha256:") || len(res.Signatures) != 1 {
		t.Fatalf("any signer: %+v", res)
	}
	sig := res.Signatures[0]
	if sig.Status != "verified" || sig.Format != "cosign" || sig.Signer != "alice@example.com" || sig.LogIndex == nil ||
		sig.Time.IsZero() || !strings.HasPrefix(sig.Signature, "sha256:") {
		t.Errorf("signature: %+v", sig)
	}

	alice := sigverify.New(s.Material(), sigverify.WithIdentity(identity(t, "alice@example.com")))
	if res := verify(alice, "signed/app", "v1"); !res.Verified || res.Reason != "" || !strings.Contains(res.Trust, "signer alice@example.com") {
		t.Errorf("alice: %+v", res)
	}
	res = verify(sigverify.New(s.Material(), sigverify.WithIdentity(identity(t, "bob@example.com"))), "signed/app", "v1")
	if res.Verified || !strings.HasPrefix(res.Reason, "untrusted (cosign): not the expected signer") ||
		res.Signatures[0].Expected != "bob@example.com (https://issuer.example)" {
		t.Errorf("bob: %+v", res)
	}
	// The signature of v2 is for another image.
	if res := verify(alice, "signed/app", "v2"); res.Verified || !strings.HasPrefix(res.Reason, "invalid (cosign): ") {
		t.Errorf("v2: %+v", res)
	}

	// Signatures made with a key need the key, not an identity.
	if res := verify(sigverify.New(s.Material(), sigverify.WithKeys(key)), "signed/app", "keyed"); !res.Verified || res.Signatures[0].Key != "cosign.pub" {
		t.Errorf("with key: %+v", res)
	}
	if res := verify(alice, "signed/app", "keyed"); res.Verified || !strings.Contains(res.Reason, "unverified (cosign): signed with a key") {
		t.Errorf("without key: %+v", res)
	}

	// A repository policy decides for its repositories.
	policy := sigverify.New(s.Material(), sigverify.WithRepositoryPolicy(
		func(repo string) bool { return repo == "signed/app" }, sigverify.WithIdentity(identity(t, "alice@example.com"))))
	if res := verify(policy, "signed/app", "v1"); !res.Verified || res.Trust != "custom trusted root, signer alice@example.com (https://issuer.example)" {
		t.Errorf("repository policy: %+v", res)
	}

	// A digest works like a tag. The fixture's signatures, a legacy .sig tag
	// first, are no valid ones.
	res = verify(alice, f.Repo, f.Index.Digest.String())
	if res.Verified || len(res.Signatures) != 2 || res.Signatures[0].Signature != f.CosignTag {
		t.Errorf("fixture: %+v", res)
	}
	if res := verify(alice, f.ChartRepo, "0.1.0"); res.Verified || res.Reason != "no signatures" || res.Signatures == nil {
		t.Errorf("unsigned: %+v", res)
	}

	if _, err := Verify(ctx, Source{Client: client, Verifier: alice}, "signed/app", "nope"); err == nil {
		t.Error("missing tag: no error")
	}
	if _, err := Verify(ctx, Source{Client: client}, "signed/app", "v1"); err == nil {
		t.Error("no verifier: no error")
	}
}

func TestVerifyNotation(t *testing.T) {
	r := ocitest.New()
	img := ocitest.PushImage(r, "signed/app", "v1")
	ca, err := sigtest.NewNotation("demo", pkix.Name{CommonName: "release", Organization: []string{"beagle.example"}, Province: []string{"WA"}, Country: []string{"US"}})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ca.Sign(img)
	if err != nil {
		t.Fatal(err)
	}
	ocitest.PushArtifact(r, "signed/app", img, "application/vnd.cncf.notary.signature", nil, sigverify.MediaTypeJWS, string(sig))
	client := newClient(t, r)
	dir := t.TempDir()
	policy := []sigtest.TrustPolicy{{Name: "demo", RegistryScopes: []string{client.Host() + "/signed/app"}, Level: "strict", Stores: []string{"ca:demo"}}}
	if err := sigtest.WriteNotationConfig(dir, policy, ca); err != nil {
		t.Fatal(err)
	}
	n, err := sigverify.LoadNotation(dir, client.Host())
	if err != nil {
		t.Fatal(err)
	}

	// Notation's trust policy decides whom to trust; no identity needed.
	res, err := Verify(ctx, Source{Client: client, Verifier: sigverify.New(nil, sigverify.WithNotation(n))}, "signed/app", "v1")
	if err != nil || !res.Verified || res.Signatures[0].Format != "notation" || !strings.Contains(res.Signatures[0].Signer, "CN=release") {
		t.Fatalf("notation: %v %+v", err, res)
	}
	res, _ = Verify(ctx, Source{Client: client, Verifier: sigverify.New(nil)}, "signed/app", "v1")
	if res.Verified || !strings.HasPrefix(res.Reason, "unverified (notation): no Notation trust policy") {
		t.Errorf("without trust policy: %+v", res)
	}
}

func TestWriteVerifyResult(t *testing.T) {
	var b bytes.Buffer
	res := &VerifyResult{Repository: "signed/app", Reference: "v1", Digest: "sha256:" + strings.Repeat("a", 64), Trust: "Sigstore public good", Reason: "no signatures"}
	if err := WriteVerifyResult(&b, res); err != nil {
		t.Fatal(err)
	}
	if want := "Reference:     signed/app:v1\nDigest:        sha256:" + strings.Repeat("a", 64) +
		"\nTrust:         Sigstore public good\nResult:        not verified: no signatures\n"; b.String() != want {
		t.Errorf("unsigned:\n%s", b.String())
	}

	b.Reset()
	res.Verified, res.Reason = true, ""
	res.Signatures = []SignatureResult{
		{Signature: "sha256-" + strings.Repeat("b", 64) + ".sig", Format: "cosign", Status: "untrusted", Signer: "bob@example.com\x1b[31m",
			Reason: "not the expected signer", Expected: "alice@example.com"},
		{Signature: "sha256:" + strings.Repeat("c", 64), Format: "cosign", Status: "verified", Key: "cosign.pub"},
	}
	if err := WriteVerifyResult(&b, res); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"Result:        verified\n\nSIGNATURE ",
		"sha256-bbbbbbbbbbbb….sig  cosign  untrusted  bob@example.com␛[31m  not the expected signer (expected alice@example.com)\n",
		"sha256:cccccccccccc       cosign  verified   key cosign.pub",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ISSUER") || strings.Contains(out, "TIME") {
		t.Errorf("empty columns shown:\n%s", out)
	}
}
