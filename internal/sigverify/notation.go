package sigverify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/notaryproject/notation-core-go/revocation"
	"github.com/notaryproject/notation-core-go/revocation/purpose"
	notation "github.com/notaryproject/notation-go"
	notationdir "github.com/notaryproject/notation-go/dir"
	notationverifier "github.com/notaryproject/notation-go/verifier"
	"github.com/notaryproject/notation-go/verifier/crl"
	"github.com/notaryproject/notation-go/verifier/trustpolicy"
	"github.com/notaryproject/notation-go/verifier/truststore"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/beagle-oci/beagle/internal/oci"

	crlutil "github.com/notaryproject/notation-core-go/revocation/crl"
)

// Notation signature envelopes.
const (
	MediaTypeJWS  = "application/jose+json"
	MediaTypeCOSE = "application/cose"
)

// ErrNoTrustPolicy reports a Notation configuration without a trust policy.
var ErrNoTrustPolicy = errors.New("no Notation trust policy")

// Notation verifies Notation signatures the way notation verify does: a
// trust policy (trustpolicy.oci.json or trustpolicy.json) picks the trust
// stores, trusted identities and verification level per registry scope,
// and the X.509 trust store under truststore/x509/{ca,signingAuthority,tsa}
// holds the root certificates.
type Notation struct {
	dir      string
	registry string
	policy   *trustpolicy.Document
	verifier notation.Verifier
}

// DefaultNotationDir is where the notation CLI keeps its configuration:
// ~/Library/Application Support/notation on macOS, ~/.config/notation on
// Linux.
func DefaultNotationDir() string {
	d, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(d, "notation")
}

// LoadNotation reads the trust policy and trust store in dir, a notation
// configuration directory. registry is the host of the registry beagle talks
// to: trust policies match artifact references like registry/repo. Without
// a trust policy in dir, the error wraps ErrNoTrustPolicy.
func LoadNotation(dir, registry string) (*Notation, error) {
	var data []byte
	err := fs.ErrNotExist
	for _, name := range []string{"trustpolicy.oci.json", notationdir.PathTrustPolicy} {
		if data, err = os.ReadFile(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
			break
		}
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%w in %s", ErrNoTrustPolicy, dir)
	case err != nil:
		return nil, fmt.Errorf("read Notation trust policy: %w", err)
	}
	var doc trustpolicy.Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("read Notation trust policy in %s: %w", dir, err)
	}
	opts, err := revocationOptions()
	if err != nil {
		return nil, err
	}
	// No plugin manager: signatures that need a verification plugin stay
	// unverified.
	v, err := notationverifier.NewWithOptions(&doc, truststore.NewX509TrustStore(notationdir.NewSysFS(dir)), nil, opts)
	if err != nil {
		return nil, fmt.Errorf("Notation trust policy in %s: %w", dir, err)
	}
	return &Notation{dir: dir, registry: registry, policy: &doc, verifier: v}, nil
}

// revocationOptions checks certificates via OCSP and CRLs like notation,
// with CRLs cached where notation caches them.
func revocationOptions() (notationverifier.VerifierOptions, error) {
	fetcher, err := crlutil.NewHTTPFetcher(&http.Client{Timeout: 5 * time.Second})
	if err != nil {
		return notationverifier.VerifierOptions{}, err
	}
	fetcher.DiscardCacheError = true
	if cacheDir, err := os.UserCacheDir(); err == nil {
		if cache, err := crl.NewFileCache(filepath.Join(cacheDir, "notation", notationdir.PathCRLCache)); err == nil {
			fetcher.Cache = cache
		}
	}
	ocsp := &http.Client{Timeout: 2 * time.Second}
	codeSigning, err := revocation.NewWithOptions(revocation.Options{OCSPHTTPClient: ocsp, CRLFetcher: fetcher, CertChainPurpose: purpose.CodeSigning})
	if err != nil {
		return notationverifier.VerifierOptions{}, err
	}
	timestamping, err := revocation.NewWithOptions(revocation.Options{OCSPHTTPClient: ocsp, CRLFetcher: fetcher, CertChainPurpose: purpose.Timestamping})
	if err != nil {
		return notationverifier.VerifierOptions{}, err
	}
	return notationverifier.VerifierOptions{RevocationCodeSigningValidator: codeSigning, RevocationTimestampingValidator: timestamping}, nil
}

// Source names the trust policy, e.g. "Notation trust policy (2 policies)".
func (n *Notation) Source() string {
	if len(n.policy.TrustPolicies) == 1 {
		return "Notation trust policy " + n.policy.TrustPolicies[0].Name
	}
	return fmt.Sprintf("Notation trust policy (%d policies)", len(n.policy.TrustPolicies))
}

// WithNotation verifies Notation signatures with n. Without it they stay
// unverified.
func WithNotation(n *Notation) Option {
	return func(v *Verifier) { v.notation = n }
}

// verifyNotation verifies the Notation signature manifest ref of subject.
func (v *Verifier) verifyNotation(ctx context.Context, f Fetcher, repo string, subject digest.Digest, ref oci.SignatureRef) Result {
	res := newResult(oci.FormatNotation)
	if v.notation == nil {
		return res.unverified("no Notation trust policy (notation policy import, or --notation-config)")
	}
	m, err := f.FetchManifestReference(ctx, repo, ref.Reference())
	if err != nil {
		return res.unverified("cannot fetch signature: %v", err)
	}
	var envelope *ocispec.Descriptor
	for i, l := range m.Layers {
		if l.MediaType == MediaTypeJWS || l.MediaType == MediaTypeCOSE {
			envelope = &m.Layers[i]
			break
		}
	}
	if envelope == nil {
		return res.invalid("no JWS or COSE envelope in the Notation signature")
	}
	// The signature names the signed manifest's media type and size too.
	// The referrer's subject has them; otherwise ask the registry.
	desc := ocispec.Descriptor{}
	if m.Subject != nil && m.Subject.Digest == subject {
		desc = ocispec.Descriptor{MediaType: m.Subject.MediaType, Digest: subject, Size: m.Subject.Size}
	} else {
		s, err := f.FetchManifestReference(ctx, repo, subject.String())
		if err != nil {
			return res.unverified("cannot fetch the signed manifest: %v", err)
		}
		desc = ocispec.Descriptor{MediaType: s.Descriptor.MediaType, Digest: subject, Size: s.Descriptor.Size}
	}
	data, err := f.FetchBlob(ctx, repo, *envelope, maxSignatureBlob)
	if err != nil {
		return res.unverified("cannot fetch signature: %v", err)
	}
	return v.notation.verify(ctx, repo, desc, data, envelope.MediaType)
}

// verify checks envelope, a signature of subject in repo, and describes
// the outcome.
func (n *Notation) verify(ctx context.Context, repo string, subject ocispec.Descriptor, envelope []byte, mediaType string) Result {
	res := newResult(oci.FormatNotation)
	reference := n.registry + "/" + repo + "@" + subject.Digest.String()
	outcome, err := n.verifier.Verify(ctx, subject, envelope, notation.VerifierVerifyOptions{
		ArtifactReference:  reference,
		SignatureMediaType: mediaType,
	})
	var noPolicy notation.ErrorNoApplicableTrustPolicy
	if errors.As(err, &noPolicy) {
		return res.unverified("no Notation trust policy applies to %s", n.registry+"/"+repo)
	}
	if outcome == nil {
		return res.unverified("%v", err)
	}
	if outcome.VerificationLevel != nil && outcome.VerificationLevel.Name == trustpolicy.LevelSkip.Name {
		return res.unverified("the Notation trust policy skips verification for %s", n.registry+"/"+repo)
	}
	if c := outcome.EnvelopeContent; c != nil {
		if chain := c.SignerInfo.CertificateChain; len(chain) > 0 {
			res.Signer = chain[0].Subject.String()
			res.Issuer = chain[0].Issuer.String()
		}
		if t, err := c.SignerInfo.AuthenticSigningTime(); err == nil {
			res.Time = t
		} else {
			res.Time = c.SignerInfo.SignedAttributes.SigningTime
		}
	}
	policy, _ := n.policy.GetApplicableTrustPolicy(reference)
	for _, r := range outcome.VerificationResults {
		if r == nil || r.Error == nil {
			continue
		}
		switch r.Type {
		case trustpolicy.TypeAuthenticity:
			// A valid signature from a certificate the policy does not
			// trust, even where the policy only logs it.
			res = res.with(Untrusted, "%v", r.Error)
			res.Expected = describePolicy(policy)
			return res
		case trustpolicy.TypeIntegrity:
			return res.invalid("%v", r.Error)
		}
		if r.Action == trustpolicy.ActionEnforce {
			return res.invalid("%s: %v", r.Type, r.Error)
		}
	}
	if err != nil {
		switch msg := err.Error(); {
		case strings.Contains(msg, "plugin"):
			return res.unverified("%v", err)
		case strings.Contains(msg, "content descriptor mismatch"):
			return res.invalid("signs another artifact (%v)", err)
		}
		return res.invalid("%v", err)
	}
	return res.with(Verified, "")
}

// describePolicy names a trust policy and whom it trusts.
func describePolicy(p *trustpolicy.TrustPolicy) string {
	if p == nil {
		return ""
	}
	who := "any identity"
	if len(p.TrustedIdentities) > 0 && p.TrustedIdentities[0] != "*" {
		who = strings.Join(p.TrustedIdentities, "; ")
	}
	return fmt.Sprintf("Notation policy %s (%s, trust stores %s)", p.Name, who, strings.Join(p.TrustStores, ", "))
}
