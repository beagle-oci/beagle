package sigtest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"time"

	notation "github.com/notaryproject/notation-go"
	"github.com/notaryproject/notation-go/signer"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// Notation is a certificate authority for Notation signatures: a root CA and
// a code signing certificate it issued.
type Notation struct {
	// Name names the CA and its trust store.
	Name string
	Root *x509.Certificate
	Leaf *x509.Certificate
	key  *ecdsa.PrivateKey
}

// NewNotation creates a root CA "<name> CA" and a code signing certificate
// with the given subject, e.g. CN=release,O=beagle.example.
func NewNotation(name string, subject pkix.Name) (*Notation, error) {
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name + " CA", Organization: subject.Organization},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               subject,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, &key.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, err
	}
	return &Notation{Name: name, Root: root, Leaf: leaf, key: key}, nil
}

// Thumbprints is the io.cncf.notary.x509chain.thumbprint#S256 annotation
// notation sets on signature manifests: the SHA-256 of each certificate.
func (n *Notation) Thumbprints() string {
	var prints []string
	for _, c := range []*x509.Certificate{n.Leaf, n.Root} {
		sum := sha256.Sum256(c.Raw)
		prints = append(prints, hex.EncodeToString(sum[:]))
	}
	data, _ := json.Marshal(prints)
	return string(data)
}

// Sign signs subject like notation sign, as a JWS envelope.
func (n *Notation) Sign(subject ocispec.Descriptor) ([]byte, error) {
	s, err := signer.NewGenericSigner(n.key, []*x509.Certificate{n.Leaf, n.Root})
	if err != nil {
		return nil, err
	}
	sig, _, err := s.Sign(context.Background(), subject, notation.SignerSignOptions{SignatureMediaType: "application/jose+json"})
	return sig, err
}

// TrustPolicy is a statement of a Notation trust policy.
type TrustPolicy struct {
	Name           string
	RegistryScopes []string
	// Level is strict, permissive, audit or skip.
	Level string
	// TrustedIdentities are like "x509.subject: CN=release, O=beagle.example";
	// empty means any identity ("*").
	TrustedIdentities []string
	// Stores are named CA trust stores, "ca:<name>".
	Stores []string
}

// WriteNotationConfig writes a notation configuration to dir: the trust
// policy and, for each CA, its root certificate as trust store
// truststore/x509/ca/<name>.
func WriteNotationConfig(dir string, policies []TrustPolicy, cas ...*Notation) error {
	for _, ca := range cas {
		store := filepath.Join(dir, "truststore", "x509", "ca", ca.Name)
		if err := os.MkdirAll(store, 0o700); err != nil {
			return err
		}
		crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Root.Raw})
		if err := os.WriteFile(filepath.Join(store, ca.Name+".crt"), crt, 0o600); err != nil {
			return err
		}
	}
	type statement struct {
		Name                  string            `json:"name"`
		RegistryScopes        []string          `json:"registryScopes"`
		SignatureVerification map[string]string `json:"signatureVerification"`
		TrustStores           []string          `json:"trustStores,omitempty"`
		TrustedIdentities     []string          `json:"trustedIdentities,omitempty"`
	}
	doc := struct {
		Version       string      `json:"version"`
		TrustPolicies []statement `json:"trustPolicies"`
	}{Version: "1.0"}
	for _, p := range policies {
		st := statement{Name: p.Name, RegistryScopes: p.RegistryScopes, SignatureVerification: map[string]string{"level": p.Level}}
		if p.Level != "skip" {
			st.TrustStores = p.Stores
			st.TrustedIdentities = p.TrustedIdentities
			if len(st.TrustedIdentities) == 0 {
				st.TrustedIdentities = []string{"*"}
			}
		}
		doc.TrustPolicies = append(doc.TrustPolicies, st)
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "trustpolicy.json"), append(data, '\n'), 0o600)
}
