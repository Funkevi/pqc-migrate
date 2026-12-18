package pqhs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Signature schemes use the TLS SignatureScheme code points.
const (
	SigEd25519   uint16 = 0x0807
	SigECDSAP256 uint16 = 0x0403
	SigMLDSA44   uint16 = 0x0904
	SigMLDSA65   uint16 = 0x0905
	SigMLDSA87   uint16 = 0x0906
)

var sigNames = map[uint16]string{
	SigEd25519: "Ed25519", SigECDSAP256: "ECDSA-P256", SigMLDSA44: "ML-DSA-44", SigMLDSA65: "ML-DSA-65", SigMLDSA87: "ML-DSA-87",
}

// SignatureName returns a readable name for a signature scheme.
func SignatureName(s uint16) string {
	if n, ok := sigNames[s]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", s)
}

// ParseSignatureScheme accepts "ed25519", "ecdsa", "ml-dsa-65", ...
func ParseSignatureScheme(name string) (uint16, error) {
	n := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(name, "-", ""), "_", ""))
	switch n {
	case "ed25519":
		return SigEd25519, nil
	case "ecdsa", "ecdsap256", "p256":
		return SigECDSAP256, nil
	case "mldsa44":
		return SigMLDSA44, nil
	case "mldsa65", "mldsa":
		return SigMLDSA65, nil
	case "mldsa87":
		return SigMLDSA87, nil
	}
	return 0, fmt.Errorf("unknown signature scheme %q", name)
}

// AllSignatureSchemes is every scheme the protocol knows, PQ first.
var AllSignatureSchemes = []uint16{SigMLDSA65, SigMLDSA87, SigMLDSA44, SigEd25519, SigECDSAP256}

const mldsaContext = "pqhs v1 server auth"

// Identity is the server's long-term signing key.
type Identity struct {
	Scheme uint16
	Signer crypto.Signer
}

// GenerateIdentity creates a fresh identity key for a scheme.
func GenerateIdentity(scheme uint16) (*Identity, error) {
	var s crypto.Signer
	var err error
	switch scheme {
	case SigEd25519:
		_, s, err = ed25519.GenerateKey(rand.Reader)
	case SigECDSAP256:
		s, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case SigMLDSA44:
		s, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case SigMLDSA65:
		s, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case SigMLDSA87:
		s, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("unsupported signature scheme 0x%04x", scheme)
	}
	if err != nil {
		return nil, err
	}
	return &Identity{Scheme: scheme, Signer: s}, nil
}

// PublicKeyDER returns the PKIX encoding of the identity's public key.
func (id *Identity) PublicKeyDER() ([]byte, error) {
	return x509.MarshalPKIXPublicKey(id.Signer.Public())
}

// Fingerprint is the SHA-256 of the PKIX public key, hex encoded.
func Fingerprint(pkix []byte) string {
	h := sha256.Sum256(pkix)
	return hex.EncodeToString(h[:])
}

func (id *Identity) sign(msg []byte) ([]byte, error) {
	switch id.Scheme {
	case SigEd25519:
		return id.Signer.Sign(rand.Reader, msg, crypto.Hash(0))
	case SigECDSAP256:
		h := sha256.Sum256(msg)
		return id.Signer.Sign(rand.Reader, h[:], crypto.SHA256)
	case SigMLDSA44, SigMLDSA65, SigMLDSA87:
		return id.Signer.Sign(nil, msg, &mldsa.Options{Context: mldsaContext})
	}
	return nil, errors.New("pqhs: unsupported signature scheme")
}

func verify(scheme uint16, pkix, msg, sig []byte) error {
	pub, err := x509.ParsePKIXPublicKey(pkix)
	if err != nil {
		return fmt.Errorf("pqhs: bad server public key: %w", err)
	}
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if scheme == SigEd25519 && ed25519.Verify(k, msg, sig) {
			return nil
		}
	case *ecdsa.PublicKey:
		h := sha256.Sum256(msg)
		if scheme == SigECDSAP256 && k.Curve == elliptic.P256() && ecdsa.VerifyASN1(k, h[:], sig) {
			return nil
		}
	case *mldsa.PublicKey:
		want := map[uint16]string{SigMLDSA44: "ML-DSA-44", SigMLDSA65: "ML-DSA-65", SigMLDSA87: "ML-DSA-87"}[scheme]
		if want != "" && k.Parameters().String() == want && mldsa.Verify(k, msg, sig, &mldsa.Options{Context: mldsaContext}) == nil {
			return nil
		}
	}
	return errors.New("pqhs: server signature does not verify")
}

// SaveIdentity writes the private key (PKCS#8 PEM) and public key (PKIX PEM).
func SaveIdentity(id *Identity, keyPath, pubPath string) error {
	der, err := x509.MarshalPKCS8PrivateKey(id.Signer)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return err
	}
	pub, err := id.PublicKeyDER()
	if err != nil {
		return err
	}
	return os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0o644)
}

// LoadIdentity reads a PKCS#8 PEM private key and works out its scheme.
func LoadIdentity(keyPath string) (*Identity, error) {
	b, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("pqhs: no PEM block in " + keyPath)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	switch s := k.(type) {
	case ed25519.PrivateKey:
		return &Identity{SigEd25519, s}, nil
	case *ecdsa.PrivateKey:
		return &Identity{SigECDSAP256, s}, nil
	case *mldsa.PrivateKey:
		m := map[string]uint16{"ML-DSA-44": SigMLDSA44, "ML-DSA-65": SigMLDSA65, "ML-DSA-87": SigMLDSA87}
		return &Identity{m[s.PublicKey().Parameters().String()], s}, nil
	}
	return nil, fmt.Errorf("pqhs: unsupported key type %T", k)
}

// LoadPublicKey reads a PKIX PEM public key and returns its DER.
func LoadPublicKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("pqhs: no PEM block in " + path)
	}
	return blk.Bytes, nil
}
