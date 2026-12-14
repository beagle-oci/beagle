package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/oci/ocitest"
	"github.com/beagle-oci/beagle/internal/sigverify/sigtest"
)

func runVerify(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	status := verify(context.Background(), args, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

func TestVerifyUsage(t *testing.T) {
	isolate(t)
	status, _, errOut := runVerify(t, "-h")
	if status != 0 || !strings.Contains(errOut, "beagle verify - check") || !strings.Contains(errOut, "-certificate-identity") {
		t.Fatalf("-h: %d %q", status, errOut)
	}
	if strings.Contains(errOut, "-no-verify") {
		t.Errorf("-h offers --no-verify:\n%s", errOut)
	}
	if status, out, _ := runVerify(t, "--version"); status != 0 || !strings.Contains(out, "beagle dev") {
		t.Fatalf("--version: %d %q", status, out)
	}
	for _, args := range [][]string{
		{"--no-verify", "localhost:1/a:b"},
		{"-o", "yaml", "localhost:1/a:b"},
		{"a", "b"},
		{},
	} {
		if status, _, errOut := runVerify(t, args...); status != 2 || errOut == "" {
			t.Errorf("%q: status %d, stderr %q", args, status, errOut)
		}
	}
	if status, _, errOut := runVerify(t, "localhost:1/a:b"); status != 1 || !strings.Contains(errOut, "cannot reach registry") {
		t.Errorf("no registry: %d %q", status, errOut)
	}
}

func TestVerifyCommand(t *testing.T) {
	isolate(t)
	r := ocitest.New()
	s, err := sigtest.New()
	if err != nil {
		t.Fatal(err)
	}
	img := ocitest.PushImage(r, "signed/app", "v1")
	bundle, err := s.SignImage(img.Digest, "alice@example.com", "https://issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	const bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	ocitest.PushArtifact(r, "signed/app", img, bundleType,
		map[string]string{oci.AnnotationSigstoreContent: "dsse-envelope", oci.AnnotationSigstorePredicateType: oci.PredicateCosignSign},
		bundleType, string(bundle))
	ocitest.PushImage(r, "plain/app", "v1")
	host := r.Start(t)
	rootJSON, err := s.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "trusted_root.json")
	if err := os.WriteFile(root, rootJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	alice := []string{"--sigstore-root", root, "--certificate-identity", "alice@example.com", "--certificate-oidc-issuer", "https://issuer.example"}

	status, out, errOut := runVerify(t, append(alice, host+"/signed/app:v1")...)
	if status != 0 || errOut != "" || !strings.Contains(out, "Result:        verified\n") ||
		!strings.Contains(out, "Trust:         trusted_root.json, signer alice@example.com (https://issuer.example)\n") ||
		!strings.Contains(out, "  cosign  verified  alice@example.com  https://issuer.example  ") {
		t.Fatalf("alice: %d %q\n%s", status, errOut, out)
	}

	// Flags may follow the target; a digest works like a tag.
	status, out, _ = runVerify(t, append([]string{host + "/signed/app@" + img.Digest.String(), "-o", "json"}, alice...)...)
	var res struct {
		Reference  string
		Verified   bool
		Signatures []struct{ Status, Signer string }
	}
	if err := json.Unmarshal([]byte(out), &res); status != 0 || err != nil || !res.Verified || res.Reference != img.Digest.String() ||
		len(res.Signatures) != 1 || res.Signatures[0].Signer != "alice@example.com" {
		t.Fatalf("json: %d %v %s", status, err, out)
	}

	// Without an expected signer the signature is valid, but not enough.
	status, out, _ = runVerify(t, "--sigstore-root", root, host+"/signed/app:v1")
	if status != 1 || !strings.Contains(out, "Result:        not verified: signed by alice@example.com (https://issuer.example), but anyone can sign keyless") {
		t.Fatalf("any signer: %d\n%s", status, out)
	}
	// ... unless it is accepted explicitly, as with cosign.
	if status, out, _ := runVerify(t, "--sigstore-root", root, "--certificate-identity-regexp", ".*", "--certificate-oidc-issuer-regexp", ".*", host+"/signed/app:v1"); status != 0 {
		t.Fatalf("any signer, explicitly: %d\n%s", status, out)
	}
	status, out, _ = runVerify(t, "--sigstore-root", root, "--certificate-identity", "bob@example.com", "--certificate-oidc-issuer", "https://issuer.example", host+"/signed/app:v1")
	if status != 1 || !strings.Contains(out, "not verified: untrusted (cosign): not the expected signer") || !strings.Contains(out, "(expected bob@example.com (https://issuer.example))") {
		t.Fatalf("bob: %d\n%s", status, out)
	}

	if status, out, _ := runVerify(t, append(alice, host+"/plain/app:v1")...); status != 1 || !strings.Contains(out, "not verified: no signatures") || strings.Contains(out, "SIGNATURE") {
		t.Errorf("unsigned: %d\n%s", status, out)
	}
	if status, _, errOut := runVerify(t, append(alice, host+"/signed/app")...); status != 2 || !strings.Contains(errOut, "name a tag or digest") {
		t.Errorf("no tag: %d %q", status, errOut)
	}
	if status, _, errOut := runVerify(t, append(alice, host+"/signed/app:nope")...); status != 1 || !strings.Contains(errOut, "beagle: signed/app:nope: ") {
		t.Errorf("missing tag: %d %q", status, errOut)
	}

	// Contexts set the signer. A context's no-verify does not apply: an
	// unsigned image is reported, not skipped.
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte(`contexts:
- {name: prod, registry: `+host+`, sigstore-root: trusted_root.json, certificate-identity: alice@example.com, certificate-oidc-issuer: https://issuer.example}
- {name: off, registry: `+host+`, no-verify: true}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if status, out, _ := runVerify(t, "--config", cfg, "--context", "prod", "signed/app:v1"); status != 0 || !strings.Contains(out, "signer alice@example.com") {
		t.Errorf("context: %d\n%s", status, out)
	}
	if status, out, _ := runVerify(t, "--config", cfg, "--context", "off", "plain/app:v1"); status != 1 || !strings.Contains(out, "Trust:         Sigstore public good\nResult:        not verified: no signatures") {
		t.Errorf("no-verify context: %d\n%s", status, out)
	}
}
