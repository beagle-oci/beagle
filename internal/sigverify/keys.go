package sigverify

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

// Key is a trusted public key for key-signed signatures.
type Key struct {
	// Name identifies the key in results, e.g. its file name.
	Name string
	// Path is the file the key was read from, if any, for cosign --key.
	Path     string
	verifier signature.Verifier
}

// LoadKey reads a PEM public key file such as the cosign.pub written by
// cosign generate-key-pair.
func LoadKey(path string) (Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Key{}, err
	}
	k, err := ParseKey(filepath.Base(path), data)
	k.Path = path
	return k, err
}

// ParseKey parses a PEM public key (ECDSA, Ed25519 or RSA).
func ParseKey(name string, pemData []byte) (Key, error) {
	pub, err := cryptoutils.UnmarshalPEMToPublicKey(pemData)
	if err != nil {
		return Key{}, fmt.Errorf("%s: %w", name, err)
	}
	v, err := signature.LoadDefaultVerifier(pub)
	if err != nil {
		return Key{}, fmt.Errorf("%s: %w", name, err)
	}
	return Key{Name: name, verifier: v}, nil
}
