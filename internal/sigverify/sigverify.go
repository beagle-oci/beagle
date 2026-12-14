// Package sigverify verifies cosign signatures with sigstore-go: Sigstore
// bundles as written by cosign v2 (--new-bundle-format) and v3, and the
// legacy layout with sha256-<hex>.sig tags.
//
// A verified keyless signature has a valid Fulcio certificate chain, a
// valid certificate transparency proof, a transparency log entry and a
// signature over the subject digest. Who signed is reported, not judged: the
// caller shows the identity and leaves the trust decision to the user.
//
// Signatures made with a key verify against the public keys given with
// WithKeys, like cosign verify --key; they need a transparency log entry
// unless WithoutTlogForKeys is set.
//
// With WithIdentity, keyless signatures must come from the expected signer,
// like cosign verify --certificate-identity; valid signatures from anyone
// else are Untrusted.
package sigverify

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/opencontainers/go-digest"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/beagle-oci/beagle/internal/oci"
)

// Status is the outcome of a signature check.
type Status int

// Statuses, ordered so that a higher one describes a set of signatures
// better (see Best).
const (
	// Unverified means the signature could not be checked: unsupported
	// format, signed with a key instead of a certificate, or the trusted
	// root or the registry was unavailable.
	Unverified Status = iota
	// Invalid means the signature, its certificate, its log entry or its
	// subject does not check out.
	Invalid
	// Untrusted means the signature is valid, but not from the signer the
	// identity policy expects.
	Untrusted
	// Verified means the signature is valid for the subject (and from the
	// expected signer, if there is an identity policy).
	Verified
)

func (s Status) String() string {
	switch s {
	case Verified:
		return "verified"
	case Untrusted:
		return "untrusted"
	case Invalid:
		return "invalid"
	default:
		return "unverified"
	}
}

// Result describes the verification of one signature.
type Result struct {
	Status Status
	// Format is the signature format, e.g. oci.FormatCosign.
	Format string
	// Reason explains an invalid or unverified result.
	Reason string

	// Signer is the identity in the signing certificate: an email address
	// or a URI such as a CI workflow.
	Signer string
	// Key names the public key a key-signed signature verified with.
	Key string
	// Issuer is the OIDC issuer that vouched for Signer or, for Notation,
	// the certificate authority that issued the signing certificate.
	Issuer string
	// SourceRepository and SourceRevision are set for CI identities, e.g.
	// GitHub Actions.
	SourceRepository string
	SourceRevision   string
	// Time is when the signature was made according to the transparency
	// log or a timestamp authority.
	Time time.Time
	// LogIndex is the transparency log index, -1 if unknown.
	LogIndex int64
	// PredicateType is the in-toto predicate of a DSSE bundle.
	PredicateType string
	// Expected describes the identity policy an Untrusted signature fails.
	Expected string
}

// Valid reports whether the signature itself checks out, whoever signed it.
func (r Result) Valid() bool { return r.Status == Verified || r.Status == Untrusted }

func newResult(format string) Result { return Result{Format: format, LogIndex: -1} }

func (r Result) with(s Status, format string, args ...any) Result {
	r.Status = s
	r.Reason = fmt.Sprintf(format, args...)
	return r
}

func (r Result) invalid(format string, args ...any) Result {
	return r.with(Invalid, format, args...)
}

func (r Result) unverified(format string, args ...any) Result {
	return r.with(Unverified, format, args...)
}

// Best picks the result that describes a set of signatures: one verified
// signature is enough; otherwise an invalid one is worth reporting before
// an unverified one.
func Best(results []Result) Result {
	best := newResult(oci.FormatCosign)
	best.Reason = "no signature"
	for i, r := range results {
		if i == 0 || r.Status > best.Status {
			best = r
		}
	}
	return best
}

// errorRetry is how long a failure to load the trusted root is reported
// before the next attempt.
const errorRetry = time.Minute

// Verifier checks signatures against Sigstore trusted material. It is safe
// for concurrent use and loads the trusted material on first use.
type Verifier struct {
	source string
	// rootPath is the trusted_root.json given, for cosign --trusted-root.
	rootPath   string
	load       func() (root.TrustedMaterial, error)
	now        func() time.Time
	keys       []Key
	ignoreTlog bool
	identity   *Identity
	policies   []*repositoryPolicy
	notation   *Notation

	mu           sync.Mutex
	material     root.TrustedMaterial
	verifier     *verify.Verifier
	keyVerifiers []*verify.Verifier
	err          error
	failedAt     time.Time
}

// Option configures a Verifier.
type Option func(*Verifier)

// WithKeys verifies key-signed signatures against these public keys, like
// cosign verify --key. A signature is valid if any of them verifies it.
func WithKeys(keys ...Key) Option {
	return func(v *Verifier) { v.keys = append(v.keys, keys...) }
}

// WithoutTlogForKeys accepts key-signed signatures without a transparency
// log entry, like cosign verify --insecure-ignore-tlog. Their signing time
// is then unknown and the trusted root is not needed for them.
func WithoutTlogForKeys() Option {
	return func(v *Verifier) { v.ignoreTlog = true }
}

// Identity is the signer keyless signatures must come from.
type Identity struct {
	id   verify.CertificateIdentity
	desc string
	// flags are the cosign verify flags for the identity.
	flags []string
}

// NewIdentity matches the certificate subject (an email address or URI)
// exactly or by regular expression, and its OIDC issuer the same way, like
// cosign's --certificate-identity(-regexp) and
// --certificate-oidc-issuer(-regexp). One of each pair is required.
func NewIdentity(subject, subjectRegexp, issuer, issuerRegexp string) (Identity, error) {
	id, err := verify.NewShortCertificateIdentity(issuer, issuerRegexp, subject, subjectRegexp)
	if err != nil {
		return Identity{}, err
	}
	desc := subject
	if desc == "" {
		desc = "~" + subjectRegexp
	}
	if issuer != "" {
		desc += " (" + issuer + ")"
	} else {
		desc += " (~" + issuerRegexp + ")"
	}
	var flags []string
	for _, f := range [][2]string{
		{"--certificate-identity", subject}, {"--certificate-identity-regexp", subjectRegexp},
		{"--certificate-oidc-issuer", issuer}, {"--certificate-oidc-issuer-regexp", issuerRegexp},
	} {
		if f[1] != "" {
			flags = append(flags, f[0], f[1])
		}
	}
	return Identity{id: id, desc: desc, flags: flags}, nil
}

// String describes the identity; "~" marks regular expressions.
func (i Identity) String() string { return i.desc }

// WithIdentity makes keyless signatures from anyone but this signer
// Untrusted. Key-signed signatures are trusted by their key instead.
func WithIdentity(id Identity) Option {
	return func(v *Verifier) { v.identity = &id }
}

// repositoryPolicy is a verifier of its own for some repositories.
type repositoryPolicy struct {
	match    func(repo string) bool
	opts     []Option
	verifier *Verifier
}

// WithRepositoryPolicy verifies the repositories match accepts with their
// own keys and signer, given by opts, instead of the verifier's. The trusted
// root stays the same. The first matching policy wins.
func WithRepositoryPolicy(match func(repo string) bool, opts ...Option) Option {
	return func(v *Verifier) {
		v.policies = append(v.policies, &repositoryPolicy{match: match, opts: opts})
	}
}

// New verifies against the given trusted material.
func New(material root.TrustedMaterial, opts ...Option) *Verifier {
	return newVerifier("custom trusted root", func() (root.TrustedMaterial, error) { return material, nil }, opts)
}

// NewPublicGood verifies against the Sigstore public-good instance, the one
// cosign uses by default. The trusted root is fetched and verified via TUF
// on first use and cached in ~/.sigstore/root, shared with cosign.
func NewPublicGood(opts ...Option) *Verifier {
	return newVerifier("Sigstore public good", func() (root.TrustedMaterial, error) {
		return root.FetchTrustedRootWithOptions(tuf.DefaultOptions().WithCacheValidity(1))
	}, opts)
}

// NewFromFile verifies against a trusted_root.json, e.g. of a private
// Sigstore instance or for offline use.
func NewFromFile(path string, opts ...Option) (*Verifier, error) {
	tr, err := root.NewTrustedRootFromPath(path)
	if err != nil {
		return nil, fmt.Errorf("read trusted root: %w", err)
	}
	v := New(tr, opts...)
	v.source = filepath.Base(path)
	v.rootPath = path
	for _, p := range v.policies {
		p.verifier.rootPath = path
	}
	return v, nil
}

func newVerifier(source string, load func() (root.TrustedMaterial, error), opts []Option) *Verifier {
	v := &Verifier{source: source, load: load, now: time.Now}
	for _, o := range opts {
		o(v)
	}
	for _, p := range v.policies {
		// Policies share the trusted root, loaded once by v, and Notation,
		// whose trust policy has scopes of its own.
		p.verifier = newVerifier(source, v.sharedMaterial, p.opts)
		p.verifier.now = func() time.Time { return v.now() }
		p.verifier.notation = v.notation
	}
	return v
}

// sharedMaterial loads the trusted root for the verifiers of repository
// policies.
func (v *Verifier) sharedMaterial() (root.TrustedMaterial, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.trustedMaterial()
}

// forRepository returns the verifier for repo: that of the first matching
// repository policy, or v.
func (v *Verifier) forRepository(repo string) *Verifier {
	for _, p := range v.policies {
		if p.match(repo) {
			return p.verifier
		}
	}
	return v
}

// Source names the trusted material and policy, e.g. "Sigstore public
// good, key cosign.pub, signer ~^https://github.com/org/".
func (v *Verifier) Source() string {
	src := v.source
	if len(v.keys) > 0 {
		names := make([]string, len(v.keys))
		for i, k := range v.keys {
			names[i] = k.Name
		}
		src += ", key " + strings.Join(names, ", ")
	}
	if v.identity != nil {
		src += ", signer " + v.identity.String()
	}
	switch n := len(v.policies); n {
	case 0:
	case 1:
		src += ", 1 repository policy"
	default:
		src += fmt.Sprintf(", %d repository policies", n)
	}
	if v.notation != nil {
		src += "; " + v.notation.Source()
	}
	return src
}

// SourceFor is Source for the signatures in repo: that of its repository
// policy, if one matches.
func (v *Verifier) SourceFor(repo string) string { return v.forRepository(repo).Source() }

// ExpectedSigner describes the signer that keyless signatures in repo must
// come from (WithIdentity), or returns "" if any valid signature is Verified.
func (v *Verifier) ExpectedSigner(repo string) string {
	if id := v.forRepository(repo).identity; id != nil {
		return id.String()
	}
	return ""
}

// trustedMaterial loads the trusted root the first time; v.mu must be
// held. Failures are cached for errorRetry.
func (v *Verifier) trustedMaterial() (root.TrustedMaterial, error) {
	if v.material != nil {
		return v.material, nil
	}
	if v.err != nil && v.now().Sub(v.failedAt) < errorRetry {
		return nil, v.err
	}
	material, err := v.load()
	if err != nil {
		v.err, v.failedAt = fmt.Errorf("trusted root unavailable: %w", err), v.now()
		return nil, v.err
	}
	v.material = material
	return material, nil
}

// sigstoreVerifier returns the sigstore-go verifier for keyless signatures.
func (v *Verifier) sigstoreVerifier() (*verify.Verifier, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.verifier != nil {
		return v.verifier, nil
	}
	material, err := v.trustedMaterial()
	if err != nil {
		return nil, err
	}
	// Like cosign: a transparency log entry and a trusted time from the log
	// or a timestamp authority are required, and certificate transparency
	// proofs (SCTs) wherever the instance runs a CT log, as the public-good
	// instance does.
	opts := []verify.VerifierOption{verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1)}
	if len(material.CTLogs()) > 0 {
		opts = append(opts, verify.WithSignedCertificateTimestamps(1))
	}
	if v.verifier, err = verify.NewVerifier(material, opts...); err != nil {
		return nil, err
	}
	return v.verifier, nil
}

// keyVerifier returns one sigstore-go verifier per configured key. They
// check the transparency log entry against the trusted root unless
// ignoreTlog is set.
func (v *Verifier) keyVerifier() ([]*verify.Verifier, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keyVerifiers != nil {
		return v.keyVerifiers, nil
	}
	opts := []verify.VerifierOption{verify.WithNoObserverTimestamps()}
	var tlog root.TrustedMaterial
	if !v.ignoreTlog {
		material, err := v.trustedMaterial()
		if err != nil {
			return nil, err
		}
		tlog = material
		opts = []verify.VerifierOption{verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1)}
	}
	verifiers := make([]*verify.Verifier, len(v.keys))
	for i, k := range v.keys {
		key := root.NewExpiringKey(k.verifier, time.Time{}, time.Time{})
		// cosign's key hints vary; with one key per verifier the hint does
		// not matter.
		var material root.TrustedMaterial = root.NewTrustedPublicKeyMaterial(
			func(string) (root.TimeConstrainedVerifier, error) { return key, nil })
		if tlog != nil {
			material = root.TrustedMaterialCollection{tlog, material}
		}
		var err error
		if verifiers[i], err = verify.NewVerifier(material, opts...); err != nil {
			return nil, err
		}
	}
	v.keyVerifiers = verifiers
	return verifiers, nil
}

// VerifyBundle verifies a Sigstore bundle for the manifest digest subject.
// DSSE bundles must name the subject in their statement, message signatures
// must sign it.
func (v *Verifier) VerifyBundle(data []byte, subject digest.Digest) Result {
	res := newResult(oci.FormatCosign)
	var b bundle.Bundle
	if err := b.UnmarshalJSON(data); err != nil {
		return res.invalid("cannot parse bundle: %v", err)
	}
	policy, err := digestPolicy(subject)
	if err != nil {
		return res.invalid("%v", err)
	}
	return v.verifyEntity(&b, policy, res)
}

// Annotations of legacy cosign signature layers.
const (
	annotationSignature   = "dev.cosignproject.cosign/signature"
	annotationCertificate = "dev.sigstore.cosign/certificate"
	annotationChain       = "dev.sigstore.cosign/chain"
	annotationBundle      = "dev.sigstore.cosign/bundle"
)

// MediaTypeSimpleSigning is the layer type of legacy cosign signatures.
const MediaTypeSimpleSigning = "application/vnd.dev.cosign.simplesigning.v1+json"

// simpleSigning is the part of the cosign simple signing payload that binds
// a signature to an image.
type simpleSigning struct {
	Critical struct {
		Image struct {
			DockerManifestDigest string `json:"docker-manifest-digest"`
		} `json:"image"`
	} `json:"critical"`
}

// rekorBundle is the Rekor inclusion promise cosign stores in the
// dev.sigstore.cosign/bundle annotation.
type rekorBundle struct {
	SignedEntryTimestamp []byte
	Payload              struct {
		Body           string `json:"body"`
		IntegratedTime int64  `json:"integratedTime"`
		LogIndex       int64  `json:"logIndex"`
		LogID          string `json:"logID"`
	}
}

// VerifyLegacy verifies a signature in the layout cosign used before
// bundles: a simple signing payload whose layer annotations carry the
// signature, the Fulcio certificate and the Rekor inclusion promise.
func (v *Verifier) VerifyLegacy(payload []byte, annotations map[string]string, subject digest.Digest) Result {
	res := newResult(oci.FormatCosign)
	var ss simpleSigning
	if err := json.Unmarshal(payload, &ss); err != nil {
		return res.invalid("cannot parse signature payload: %v", err)
	}
	if got := ss.Critical.Image.DockerManifestDigest; got != subject.String() {
		return res.invalid("signature is for %s, not %s", got, subject)
	}
	sig, err := base64.StdEncoding.DecodeString(annotations[annotationSignature])
	if err != nil || len(sig) == 0 {
		return res.invalid("missing or malformed signature annotation")
	}
	keyed := strings.TrimSpace(annotations[annotationCertificate]) == ""
	material := &protobundle.VerificationMaterial{}
	if keyed {
		if len(v.keys) == 0 {
			return res.unverified(errNoKey)
		}
		material.Content = &protobundle.VerificationMaterial_PublicKey{PublicKey: &protocommon.PublicKeyIdentifier{}}
	} else {
		certs, err := parseCertificates(annotations[annotationCertificate] + "\n" + annotations[annotationChain])
		if err != nil {
			return res.invalid("cannot parse certificate: %v", err)
		}
		chain := make([]*protocommon.X509Certificate, len(certs))
		for i, c := range certs {
			chain[i] = &protocommon.X509Certificate{RawBytes: c.Raw}
		}
		material.Content = &protobundle.VerificationMaterial_X509CertificateChain{
			X509CertificateChain: &protocommon.X509CertificateChain{Certificates: chain},
		}
	}
	switch {
	case annotations[annotationBundle] != "":
		tle, err := legacyLogEntry(annotations[annotationBundle])
		if err != nil {
			return res.invalid("cannot parse transparency log entry: %v", err)
		}
		material.TlogEntries = []*protorekor.TransparencyLogEntry{tle}
	case !keyed:
		return res.invalid("not recorded in a transparency log")
	}

	sum := sha256.Sum256(payload)
	mediaType, err := bundle.MediaTypeString("0.1")
	if err != nil {
		return res.invalid("%v", err)
	}
	b, err := bundle.NewBundle(&protobundle.Bundle{
		MediaType:            mediaType,
		VerificationMaterial: material,
		Content: &protobundle.Bundle_MessageSignature{MessageSignature: &protocommon.MessageSignature{
			MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: sum[:]},
			Signature:     sig,
		}},
	})
	if err != nil {
		return res.invalid("%v", err)
	}
	return v.verifyEntity(b, verify.WithArtifact(bytes.NewReader(payload)), res)
}

// legacyLogEntry turns the dev.sigstore.cosign/bundle annotation into a
// transparency log entry with an inclusion promise.
func legacyLogEntry(annotation string) (*protorekor.TransparencyLogEntry, error) {
	var rb rekorBundle
	if err := json.Unmarshal([]byte(annotation), &rb); err != nil {
		return nil, err
	}
	body, err := base64.StdEncoding.DecodeString(rb.Payload.Body)
	if err != nil {
		return nil, fmt.Errorf("body: %w", err)
	}
	logID, err := hex.DecodeString(rb.Payload.LogID)
	if err != nil {
		return nil, fmt.Errorf("log ID: %w", err)
	}
	var kind struct {
		Kind       string `json:"kind"`
		APIVersion string `json:"apiVersion"`
	}
	if err := json.Unmarshal(body, &kind); err != nil {
		return nil, fmt.Errorf("body: %w", err)
	}
	return &protorekor.TransparencyLogEntry{
		LogIndex:          rb.Payload.LogIndex,
		LogId:             &protocommon.LogId{KeyId: logID},
		KindVersion:       &protorekor.KindVersion{Kind: kind.Kind, Version: kind.APIVersion},
		IntegratedTime:    rb.Payload.IntegratedTime,
		InclusionPromise:  &protorekor.InclusionPromise{SignedEntryTimestamp: rb.SignedEntryTimestamp},
		CanonicalizedBody: body,
	}, nil
}

func parseCertificates(data string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := []byte(data)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no PEM certificate")
	}
	return certs, nil
}

func digestPolicy(subject digest.Digest) (verify.ArtifactPolicyOption, error) {
	if err := subject.Validate(); err != nil {
		return nil, fmt.Errorf("invalid subject digest: %w", err)
	}
	raw, err := hex.DecodeString(subject.Encoded())
	if err != nil {
		return nil, err
	}
	return verify.WithArtifactDigest(subject.Algorithm().String(), raw), nil
}

// verifyEntity runs the sigstore-go verification and fills res from the
// verified certificate, timestamps and statement.
func (v *Verifier) verifyEntity(e verify.SignedEntity, artifact verify.ArtifactPolicyOption, res Result) Result {
	content, err := e.VerificationContent()
	if err != nil {
		return res.invalid("%v", err)
	}
	if content.Certificate() == nil {
		return v.verifyWithKeys(e, artifact, res)
	}
	sv, err := v.sigstoreVerifier()
	if err != nil {
		return res.unverified("%v", err)
	}
	out, err := sv.Verify(e, verify.NewPolicy(artifact, verify.WithoutIdentitiesUnsafe()))
	if err != nil {
		return res.invalid("%v", err)
	}
	res = res.verified(e, out)
	// The identity is checked after the signature, to tell a valid signature
	// from the wrong signer apart from an invalid one.
	if v.identity != nil && out.Signature != nil && out.Signature.Certificate != nil {
		if err := v.identity.id.Verify(*out.Signature.Certificate); err != nil {
			res = res.with(Untrusted, "not the expected signer: %v", err)
			res.Expected = v.identity.String()
		}
	}
	return res
}

// errNoKey is the reason for key-signed signatures without --key.
const errNoKey = "signed with a key; pass the public key with --key"

// verifyWithKeys verifies a key-signed entity with each configured key.
func (v *Verifier) verifyWithKeys(e verify.SignedEntity, artifact verify.ArtifactPolicyOption, res Result) Result {
	if len(v.keys) == 0 {
		return res.unverified(errNoKey)
	}
	if !v.ignoreTlog {
		if entries, err := e.TlogEntries(); err == nil && len(entries) == 0 {
			return res.unverified("not recorded in a transparency log; accept that with --insecure-ignore-tlog")
		}
	}
	verifiers, err := v.keyVerifier()
	if err != nil {
		return res.unverified("%v", err)
	}
	var last error
	for i, kv := range verifiers {
		out, err := kv.Verify(e, verify.NewPolicy(artifact, verify.WithKey()))
		if err == nil {
			res.Key = v.keys[i].Name
			return res.verified(e, out)
		}
		last = err
	}
	if len(v.keys) == 1 {
		return res.invalid("does not verify with key %s: %v", v.keys[0].Name, last)
	}
	return res.invalid("does not verify with any of %d keys: %v", len(v.keys), last)
}

// verified fills a verified result from sigstore-go's verification output.
func (res Result) verified(e verify.SignedEntity, out *verify.VerificationResult) Result {
	res.Status, res.Reason = Verified, ""
	if out.Signature != nil && out.Signature.Certificate != nil {
		c := out.Signature.Certificate
		res.Signer, res.Issuer = c.SubjectAlternativeName, c.Issuer
		res.SourceRepository, res.SourceRevision = c.SourceRepositoryURI, c.SourceRepositoryDigest
	}
	for _, ts := range out.VerifiedTimestamps {
		if res.Time.IsZero() || ts.Timestamp.Before(res.Time) {
			res.Time = ts.Timestamp
		}
	}
	if out.Statement != nil {
		res.PredicateType = out.Statement.PredicateType
	}
	if entries, err := e.TlogEntries(); err == nil && len(entries) > 0 {
		res.LogIndex = entries[0].LogIndex()
	}
	return res
}
