package report

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/beagle-oci/beagle/internal/oci"
	"github.com/beagle-oci/beagle/internal/sigverify"
)

// VerifyResult is what beagle verify reports: the signatures attached to a
// manifest, each verified, and whether one of them is trusted.
type VerifyResult struct {
	Repository string `json:"repository"`
	Reference  string `json:"reference"`
	Digest     string `json:"digest"`
	// Verified is set if a signature is valid and trusted, see Verify.
	Verified bool `json:"verified"`
	// Reason says why the manifest is not verified.
	Reason string `json:"reason,omitempty"`
	// Trust describes what the signatures are checked against: the trusted
	// root, keys, the expected signer and the Notation trust policy.
	Trust      string            `json:"trust"`
	Signatures []SignatureResult `json:"signatures"`
	// Warning says what could not be found out, e.g. some attachments.
	Warning string `json:"warning,omitempty"`
}

// SignatureResult is the verification of one signature.
type SignatureResult struct {
	// Signature is the signature manifest: its digest, or the tag of a
	// cosign legacy signature.
	Signature        string    `json:"signature"`
	Format           string    `json:"format"`
	Status           string    `json:"status"`
	Signer           string    `json:"signer,omitempty"`
	Key              string    `json:"key,omitempty"`
	Issuer           string    `json:"issuer,omitempty"`
	SourceRepository string    `json:"sourceRepository,omitempty"`
	SourceRevision   string    `json:"sourceRevision,omitempty"`
	Time             time.Time `json:"time,omitzero"`
	// LogIndex is the transparency log index, if the signature has one.
	LogIndex *int64 `json:"logIndex,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Expected string `json:"expected,omitempty"`
}

// Verify resolves reference and verifies every signature attached to it
// with src.Verifier. The result is verified if a signature is valid and
// trusted: made with a key the verifier has, by the signer it expects in
// repo, or trusted by the Notation trust policy. Like for cosign verify, a
// valid keyless signature does not count without an expected signer:
// anyone can sign keyless.
func Verify(ctx context.Context, src Source, repo, reference string) (*VerifyResult, error) {
	if src.Verifier == nil {
		return nil, errors.New("signature verification is off")
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	// A HEAD request, which does not count against Docker Hub's pull rate
	// limit.
	desc, err := src.Client.ResolveTag(ctx, repo, reference)
	if err != nil {
		return nil, err
	}
	out := &VerifyResult{
		Repository: repo, Reference: reference, Digest: desc.Digest.String(),
		Trust: src.Verifier.SourceFor(repo), Signatures: []SignatureResult{},
	}
	a, err := src.Client.Attachments(ctx, repo, desc)
	if err != nil {
		if len(a.SignatureRefs) == 0 {
			return nil, fmt.Errorf("cannot list signatures: %w", err)
		}
		out.Warning = "attachments: " + err.Error()
	}

	results := src.Verifier.Signatures(ctx, src.Client, repo, desc.Digest, a.SignatureRefs)
	expected := src.Verifier.ExpectedSigner(repo)
	var anyone *sigverify.Result
	for i, r := range results {
		out.Signatures = append(out.Signatures, signatureResult(a.SignatureRefs[i], r))
		if r.Status != sigverify.Verified {
			continue
		}
		switch {
		case r.Key != "", r.Format == oci.FormatNotation, expected != "":
			out.Verified = true
		case anyone == nil:
			anyone = &results[i]
		}
	}
	switch {
	case out.Verified:
	case len(results) == 0:
		out.Reason = "no signatures"
	case anyone != nil:
		out.Reason = fmt.Sprintf("signed by %s (%s), but anyone can sign keyless: "+
			"name the expected signer with --certificate-identity(-regexp) and --certificate-oidc-issuer(-regexp)",
			anyone.Signer, anyone.Issuer)
	default:
		b := sigverify.Best(results)
		out.Reason = fmt.Sprintf("%s (%s): %s", b.Status, b.Format, b.Reason)
	}
	return out, nil
}

func signatureResult(ref oci.SignatureRef, r sigverify.Result) SignatureResult {
	s := SignatureResult{
		Signature: ref.Reference(), Format: r.Format, Status: r.Status.String(),
		Signer: r.Signer, Key: r.Key, Issuer: r.Issuer,
		SourceRepository: r.SourceRepository, SourceRevision: r.SourceRevision, Time: r.Time.UTC(),
		Reason: r.Reason, Expected: r.Expected,
	}
	if r.LogIndex >= 0 {
		i := r.LogIndex
		s.LogIndex = &i
	}
	return s
}
