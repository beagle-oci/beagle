package sigverify

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCosignChecks(t *testing.T) {
	anySigner := []string{"--certificate-identity-regexp", ".*", "--certificate-oidc-issuer-regexp", ".*"}
	var none *Verifier
	if got := none.CosignChecks("x"); len(got) != 1 || got[0].Name != "any signer" || !slices.Equal(got[0].Flags, anySigner) {
		t.Errorf("no verifier: %+v", got)
	}

	kp, _ := newKey(t)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(keyPath, kp.PublicPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := LoadKey(keyPath)
	if err != nil || key.Path != keyPath {
		t.Fatalf("LoadKey: %v %q", err, key.Path)
	}
	s := newSigstore(t)
	rootPath := filepath.Join(dir, "trusted_root.json")
	if err := os.WriteFile(rootPath, must[[]byte](t)(s.TrustedRootJSON()), 0o600); err != nil {
		t.Fatal(err)
	}
	signer := must[Identity](t)(NewIdentity("release@beagle.example", "", "", "^https://accounts\\.beagle\\.example$"))
	team := must[Identity](t)(NewIdentity("", "^team@", "https://issuer.example", ""))
	v, err := NewFromFile(rootPath, WithKeys(key, Key{Name: "inline"}), WithoutTlogForKeys(), WithIdentity(signer),
		WithRepositoryPolicy(func(r string) bool { return strings.HasPrefix(r, "team/") }, WithIdentity(team)))
	if err != nil {
		t.Fatal(err)
	}
	got := v.CosignChecks("app")
	want := []CosignCheck{
		{Name: "key release.pub", Flags: []string{"--key", keyPath, "--trusted-root", rootPath, "--insecure-ignore-tlog"}},
		{Name: "signer release@beagle.example (~^https://accounts\\.beagle\\.example$)", Flags: []string{
			"--certificate-identity", "release@beagle.example", "--certificate-oidc-issuer-regexp", "^https://accounts\\.beagle\\.example$",
			"--trusted-root", rootPath}},
	}
	if len(got) != len(want) {
		t.Fatalf("checks %+v", got)
	}
	for i := range want {
		if got[i].Name != want[i].Name || !slices.Equal(got[i].Flags, want[i].Flags) {
			t.Errorf("check %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	// A repository policy has its own signer and shares the trusted root.
	got = v.CosignChecks("team/app")
	if len(got) != 1 || !slices.Equal(got[0].Flags, []string{"--certificate-identity-regexp", "^team@", "--certificate-oidc-issuer", "https://issuer.example", "--trusted-root", rootPath}) {
		t.Errorf("policy: %+v", got)
	}
	// The public-good instance needs no trusted root.
	if got := NewPublicGood().CosignChecks("app"); len(got) != 1 || !slices.Equal(got[0].Flags, anySigner) {
		t.Errorf("public good: %+v", got)
	}
}
