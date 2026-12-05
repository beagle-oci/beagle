// Package sigtest creates cosign and Notation signatures for tests and demos.
// Cosign signatures come from sigstore-go's virtual Sigstore instance (Fulcio,
// Rekor, CT log and timestamp authority in memory), so they verify against
// Material or TrustedRootJSON and nothing else. Notation signatures come from
// a throwaway certificate authority (NewNotation) whose trust store and trust
// policy WriteNotationConfig writes.
package sigtest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/opencontainers/go-digest"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/rekor/pkg/pki"
	"github.com/sigstore/rekor/pkg/types"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// PredicateCosignSign is the predicate of cosign image signatures.
const PredicateCosignSign = "https://sigstore.dev/cosign/sign/v1"

// Sigstore is a virtual Sigstore instance.
type Sigstore struct {
	ca *ca.VirtualSigstore
}

// New starts a virtual Sigstore instance with fresh keys.
func New() (*Sigstore, error) {
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		return nil, err
	}
	return &Sigstore{ca: vs}, nil
}

// noCTLogs hides the virtual CT log: its certificates carry no SCTs.
type noCTLogs struct{ root.TrustedMaterial }

func (noCTLogs) CTLogs() map[string]*root.TransparencyLog { return nil }

// Material is the trusted material to verify this instance's signatures.
// The virtual Fulcio issues certificates without SCTs, so it lists no CT log.
func (s *Sigstore) Material() root.TrustedMaterial { return noCTLogs{s.ca} }

// TrustedRootJSON returns Material as a trusted_root.json whose Rekor key
// does not expire, so demo data stays verifiable.
func (s *Sigstore) TrustedRootJSON() ([]byte, error) {
	logs := map[string]*root.TransparencyLog{}
	for id, l := range s.ca.RekorLogs() {
		c := *l
		// The virtual instance keeps the hex log ID as bytes; trusted roots
		// store the raw key ID.
		raw, err := hex.DecodeString(string(l.ID))
		if err != nil {
			return nil, err
		}
		c.ID, c.ValidityPeriodEnd = raw, time.Time{}
		logs[id] = &c
	}
	tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01,
		s.ca.FulcioCertificateAuthorities(), nil, s.ca.TimestampingAuthorities(), logs)
	if err != nil {
		return nil, err
	}
	return tr.MarshalJSON()
}

// nowForLeaf is the signing time: the virtual Fulcio issues certificates
// valid for ten minutes from now, and sigstore-go's own helpers sign five
// minutes in.
func nowForLeaf() time.Time { return time.Now().Add(5 * time.Minute) }

// statement is an in-toto v1 statement about one manifest digest.
func statement(subject digest.Digest, predicateType string, predicate json.RawMessage) ([]byte, error) {
	if predicate == nil {
		predicate = json.RawMessage(`{}`)
	}
	return json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []map[string]any{{"digest": map[string]string{subject.Algorithm().String(): subject.Encoded()}}},
		"predicateType": predicateType,
		"predicate":     predicate,
	})
}

// SignImage signs subject the way cosign v3 does: a DSSE envelope with a
// cosign/sign statement in a v0.3 bundle.
func (s *Sigstore) SignImage(subject digest.Digest, identity, issuer string) ([]byte, error) {
	return s.Attest(subject, PredicateCosignSign, identity, issuer)
}

// Attest returns a v0.3 bundle with a DSSE statement about subject and an
// empty predicate.
func (s *Sigstore) Attest(subject digest.Digest, predicateType, identity, issuer string) ([]byte, error) {
	return s.AttestPredicate(subject, predicateType, nil, identity, issuer)
}

// AttestPredicate returns a v0.3 bundle with a DSSE statement about subject
// that carries predicate, like cosign attest --predicate.
func (s *Sigstore) AttestPredicate(subject digest.Digest, predicateType string, predicate json.RawMessage, identity, issuer string) ([]byte, error) {
	body, err := statement(subject, predicateType, predicate)
	if err != nil {
		return nil, err
	}
	e, err := s.ca.AttestAtTime(identity, issuer, body, nowForLeaf(), true)
	if err != nil {
		return nil, err
	}
	return s.bundleJSON(e, "0.3")
}

// SignMessage returns a v0.1 bundle with a message signature over artifact,
// so the signed digest is sha256(artifact).
func (s *Sigstore) SignMessage(artifact []byte, identity, issuer string) ([]byte, error) {
	e, err := s.ca.SignAtTimeWithVersion(identity, issuer, artifact, nowForLeaf(), "v0.1")
	if err != nil {
		return nil, err
	}
	return s.bundleJSON(e, "0.1")
}

// legacyPayload is the simple signing payload cosign signs for subject.
func legacyPayload(subject digest.Digest) ([]byte, error) {
	return json.Marshal(map[string]any{
		"critical": map[string]any{
			"identity": map[string]string{"docker-reference": "example.test/repo"},
			"image":    map[string]string{"docker-manifest-digest": subject.String()},
			"type":     "cosign container image signature",
		},
		"optional": nil,
	})
}

// rekorBundle renders a log entry as cosign's dev.sigstore.cosign/bundle
// annotation.
func rekorBundle(tle *protorekor.TransparencyLogEntry) (string, error) {
	rb, err := json.Marshal(map[string]any{
		"SignedEntryTimestamp": tle.GetInclusionPromise().GetSignedEntryTimestamp(),
		"Payload": map[string]any{
			"body":           base64.StdEncoding.EncodeToString(tle.GetCanonicalizedBody()),
			"integratedTime": tle.GetIntegratedTime(),
			"logIndex":       tle.GetLogIndex(),
			"logID":          hex.EncodeToString(tle.GetLogId().GetKeyId()),
		},
	})
	return string(rb), err
}

// SignLegacy signs subject the way cosign did before bundles: it returns
// the simple signing payload and the annotations of its layer.
func (s *Sigstore) SignLegacy(subject digest.Digest, identity, issuer string) ([]byte, map[string]string, error) {
	payload, err := legacyPayload(subject)
	if err != nil {
		return nil, nil, err
	}
	e, err := s.ca.SignAtTimeWithVersion(identity, issuer, payload, nowForLeaf(), "v0.1")
	if err != nil {
		return nil, nil, err
	}
	sc, err := e.SignatureContent()
	if err != nil {
		return nil, nil, err
	}
	vc, err := e.VerificationContent()
	if err != nil {
		return nil, nil, err
	}
	certPEM, err := cryptoutils.MarshalCertificateToPEM(vc.Certificate())
	if err != nil {
		return nil, nil, err
	}
	tle, err := s.logEntry(e)
	if err != nil {
		return nil, nil, err
	}
	rb, err := rekorBundle(tle)
	if err != nil {
		return nil, nil, err
	}
	return payload, map[string]string{
		"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(sc.Signature()),
		"dev.sigstore.cosign/certificate":    string(certPEM),
		"dev.sigstore.cosign/bundle":         rb,
	}, nil
}

// KeyPair is a signing key like the one cosign generate-key-pair writes.
type KeyPair struct {
	priv *ecdsa.PrivateKey
	// PublicPEM is the public key as in cosign.pub.
	PublicPEM []byte
}

// NewKeyPair generates an ECDSA P-256 key pair, cosign's default.
func NewKeyPair() (*KeyPair, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pub, err := cryptoutils.MarshalPublicKeyToPEM(priv.Public())
	if err != nil {
		return nil, err
	}
	return &KeyPair{priv: priv, PublicPEM: pub}, nil
}

func (k *KeyPair) sign(data []byte) ([]byte, error) {
	sum := sha256.Sum256(data)
	return ecdsa.SignASN1(rand.Reader, k.priv, sum[:])
}

// pae is the DSSE pre-authentication encoding that DSSE signatures cover.
func pae(payloadType string, payload []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload)
}

// SignImageWithKey signs subject like cosign v3 with --key: a DSSE
// cosign/sign statement in a v0.3 bundle that names the key by hint. With
// withTlog it is logged in this instance's Rekor; without, it is what
// cosign --tlog-upload=false produces.
func (s *Sigstore) SignImageWithKey(k *KeyPair, subject digest.Digest, withTlog bool) ([]byte, error) {
	body, err := statement(subject, PredicateCosignSign, nil)
	if err != nil {
		return nil, err
	}
	const payloadType = "application/vnd.in-toto+json"
	sig, err := k.sign(pae(payloadType, body))
	if err != nil {
		return nil, err
	}
	pb := &protobundle.Bundle{
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_PublicKey{PublicKey: &protocommon.PublicKeyIdentifier{Hint: "cosign.pub"}},
		},
		Content: &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &protodsse.Envelope{
			Payload: body, PayloadType: payloadType, Signatures: []*protodsse.Signature{{Sig: sig}},
		}},
	}
	if pb.MediaType, err = bundle.MediaTypeString("0.3"); err != nil {
		return nil, err
	}
	if withTlog {
		env, err := json.Marshal(dsse.Envelope{
			PayloadType: payloadType,
			Payload:     base64.StdEncoding.EncodeToString(body),
			Signatures:  []dsse.Signature{{Sig: base64.StdEncoding.EncodeToString(sig)}},
		})
		if err != nil {
			return nil, err
		}
		tle, err := s.keyLogEntry("dsse", env, k.PublicPEM, sig, true)
		if err != nil {
			return nil, err
		}
		pb.VerificationMaterial.TlogEntries = []*protorekor.TransparencyLogEntry{tle}
	}
	if _, err := bundle.NewBundle(pb); err != nil {
		return nil, fmt.Errorf("invalid test bundle: %w", err)
	}
	return protojson.Marshal(pb)
}

// SignLegacyWithKey signs subject like cosign before v3 with --key: the
// simple signing payload and its layer annotations, with a Rekor bundle if
// withTlog.
func (s *Sigstore) SignLegacyWithKey(k *KeyPair, subject digest.Digest, withTlog bool) ([]byte, map[string]string, error) {
	payload, err := legacyPayload(subject)
	if err != nil {
		return nil, nil, err
	}
	sig, err := k.sign(payload)
	if err != nil {
		return nil, nil, err
	}
	ann := map[string]string{"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(sig)}
	if withTlog {
		tle, err := s.keyLogEntry("hashedrekord", payload, k.PublicPEM, sig, false)
		if err != nil {
			return nil, nil, err
		}
		if ann["dev.sigstore.cosign/bundle"], err = rekorBundle(tle); err != nil {
			return nil, nil, err
		}
	}
	return payload, ann, nil
}

// keyLogEntry logs a key-signed artifact in the virtual Rekor: a dsse
// entry for an envelope or a hashedrekord entry for a blob.
func (s *Sigstore) keyLogEntry(kind string, artifact, publicPEM, sig []byte, withProof bool) (*protorekor.TransparencyLogEntry, error) {
	ctx := context.Background()
	props := types.ArtifactProperties{PublicKeyBytes: [][]byte{publicPEM}, PKIFormat: string(pki.X509), SignatureBytes: sig}
	if kind == "hashedrekord" {
		sum := sha256.Sum256(artifact)
		props.ArtifactHash = hex.EncodeToString(sum[:])
	} else {
		props.ArtifactBytes = artifact
	}
	const version = "0.0.1"
	proposed, err := types.NewProposedEntry(ctx, kind, version, props)
	if err != nil {
		return nil, err
	}
	entry, err := types.CreateVersionedEntry(proposed)
	if err != nil {
		return nil, err
	}
	body, err := types.CanonicalizeEntry(ctx, entry)
	if err != nil {
		return nil, err
	}
	var logID string
	for id := range s.ca.RekorLogs() {
		logID = id
	}
	rawID, err := hex.DecodeString(logID)
	if err != nil {
		return nil, err
	}
	tle := &protorekor.TransparencyLogEntry{
		LogId:             &protocommon.LogId{KeyId: rawID},
		KindVersion:       &protorekor.KindVersion{Kind: kind, Version: version},
		IntegratedTime:    time.Now().Unix(),
		CanonicalizedBody: body,
	}
	set, err := s.ca.RekorSignPayload(tlog.RekorPayload{
		Body:           base64.StdEncoding.EncodeToString(body),
		IntegratedTime: tle.IntegratedTime,
		LogIndex:       tle.LogIndex,
		LogID:          logID,
	})
	if err != nil {
		return nil, err
	}
	tle.InclusionPromise = &protorekor.InclusionPromise{SignedEntryTimestamp: set}
	if withProof {
		p, err := s.ca.GetInclusionProof(body)
		if err != nil {
			return nil, err
		}
		rootHash, err := hex.DecodeString(*p.RootHash)
		if err != nil {
			return nil, err
		}
		proof := &protorekor.InclusionProof{LogIndex: *p.LogIndex, RootHash: rootHash, TreeSize: *p.TreeSize,
			Checkpoint: &protorekor.Checkpoint{Envelope: *p.Checkpoint}}
		for _, h := range p.Hashes {
			b, err := hex.DecodeString(h)
			if err != nil {
				return nil, err
			}
			proof.Hashes = append(proof.Hashes, b)
		}
		tle.InclusionProof = proof
	}
	return tle, nil
}

// logEntry completes the test entity's log entry with its kind and an
// inclusion promise, which the virtual instance does not export.
func (s *Sigstore) logEntry(e *ca.TestEntity) (*protorekor.TransparencyLogEntry, error) {
	entries, err := e.TlogEntries()
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, errors.New("no log entry")
	}
	tle, ok := proto.Clone(entries[0].TransparencyLogEntry()).(*protorekor.TransparencyLogEntry)
	if !ok {
		return nil, errors.New("unexpected log entry type")
	}
	var kind struct {
		Kind       string `json:"kind"`
		APIVersion string `json:"apiVersion"`
	}
	if err := json.Unmarshal(tle.CanonicalizedBody, &kind); err != nil {
		return nil, err
	}
	tle.KindVersion = &protorekor.KindVersion{Kind: kind.Kind, Version: kind.APIVersion}
	set, err := s.ca.RekorSignPayload(tlog.RekorPayload{
		Body:           base64.StdEncoding.EncodeToString(tle.CanonicalizedBody),
		IntegratedTime: tle.IntegratedTime,
		LogIndex:       tle.LogIndex,
		LogID:          hex.EncodeToString(tle.LogId.KeyId),
	})
	if err != nil {
		return nil, err
	}
	tle.InclusionPromise = &protorekor.InclusionPromise{SignedEntryTimestamp: set}
	return tle, nil
}

func (s *Sigstore) bundleJSON(e *ca.TestEntity, version string) ([]byte, error) {
	vc, err := e.VerificationContent()
	if err != nil {
		return nil, err
	}
	sc, err := e.SignatureContent()
	if err != nil {
		return nil, err
	}
	tle, err := s.logEntry(e)
	if err != nil {
		return nil, err
	}
	timestamps, err := e.Timestamps()
	if err != nil {
		return nil, err
	}
	mediaType, err := bundle.MediaTypeString(version)
	if err != nil {
		return nil, err
	}
	pb := &protobundle.Bundle{
		MediaType: mediaType,
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_Certificate{
				Certificate: &protocommon.X509Certificate{RawBytes: vc.Certificate().Raw},
			},
			TlogEntries:               []*protorekor.TransparencyLogEntry{tle},
			TimestampVerificationData: &protobundle.TimestampVerificationData{},
		},
	}
	for _, ts := range timestamps {
		pb.VerificationMaterial.TimestampVerificationData.Rfc3161Timestamps = append(
			pb.VerificationMaterial.TimestampVerificationData.Rfc3161Timestamps,
			&protocommon.RFC3161SignedTimestamp{SignedTimestamp: ts})
	}
	if env := sc.EnvelopeContent(); env != nil {
		raw := env.RawEnvelope()
		payload, err := base64.StdEncoding.DecodeString(raw.Payload)
		if err != nil {
			return nil, err
		}
		de := &protodsse.Envelope{Payload: payload, PayloadType: raw.PayloadType}
		for _, sig := range raw.Signatures {
			b, err := base64.StdEncoding.DecodeString(sig.Sig)
			if err != nil {
				return nil, err
			}
			de.Signatures = append(de.Signatures, &protodsse.Signature{Sig: b, Keyid: sig.KeyID})
		}
		pb.Content = &protobundle.Bundle_DsseEnvelope{DsseEnvelope: de}
	} else {
		ms := sc.MessageSignatureContent()
		pb.Content = &protobundle.Bundle_MessageSignature{MessageSignature: &protocommon.MessageSignature{
			MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: ms.Digest()},
			Signature:     ms.Signature(),
		}}
	}
	if _, err := bundle.NewBundle(pb); err != nil {
		return nil, fmt.Errorf("invalid test bundle: %w", err)
	}
	return protojson.Marshal(pb)
}
