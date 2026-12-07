package sigverify

// CosignCheck is a way to check signatures with cosign verify that matches
// how beagle checks them.
type CosignCheck struct {
	// Name says what the check trusts: "signer …", "any signer" or "key
	// cosign.pub".
	Name string
	// Flags are the flags of cosign verify (and verify-attestation).
	Flags []string
}

// CosignChecks returns the cosign verify flags that check the signatures in
// repo like v: one set for each public key (cosign takes one key at a time)
// and one for keyless signatures, with the expected signer or, without one,
// any signer. A trusted_root.json given to beagle is passed on with
// --trusted-root. A nil v checks keyless signatures from any signer.
func (v *Verifier) CosignChecks(repo string) []CosignCheck {
	if v != nil {
		v = v.forRepository(repo)
	}
	var root []string
	if v != nil && v.rootPath != "" {
		root = []string{"--trusted-root", v.rootPath}
	}
	var checks []CosignCheck
	if v != nil {
		for _, k := range v.keys {
			if k.Path == "" {
				continue
			}
			flags := append([]string{"--key", k.Path}, root...)
			if v.ignoreTlog {
				flags = append(flags, "--insecure-ignore-tlog")
			}
			checks = append(checks, CosignCheck{Name: "key " + k.Name, Flags: flags})
		}
	}
	keyless := CosignCheck{Name: "any signer", Flags: []string{"--certificate-identity-regexp", ".*", "--certificate-oidc-issuer-regexp", ".*"}}
	if v != nil && v.identity != nil {
		keyless = CosignCheck{Name: "signer " + v.identity.String(), Flags: v.identity.flags}
	}
	keyless.Flags = append(append([]string(nil), keyless.Flags...), root...)
	return append(checks, keyless)
}
