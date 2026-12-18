package kem

import (
	"crypto/ecdh"
	"crypto/rand"
)

// ecdhScheme adapts an elliptic-curve Diffie-Hellman group to the KEM
// interface. These are the quantum-vulnerable baselines.
type ecdhScheme struct {
	name  string
	id    uint16
	curve ecdh.Curve
	pkLen int
	ssLen int
}

var (
	// X25519 (TLS NamedGroup 0x001d). Broken by Shor's algorithm.
	X25519 Scheme = &ecdhScheme{name: "X25519", id: 0x001d, curve: ecdh.X25519(), pkLen: 32, ssLen: 32}
	// P256 (secp256r1, TLS NamedGroup 0x0017). Broken by Shor's algorithm.
	P256 Scheme = &ecdhScheme{name: "P256", id: 0x0017, curve: ecdh.P256(), pkLen: 65, ssLen: 32}
	// P384 (secp384r1, TLS NamedGroup 0x0018). Broken by Shor's algorithm.
	P384 Scheme = &ecdhScheme{name: "P384", id: 0x0018, curve: ecdh.P384(), pkLen: 97, ssLen: 48}
)

func (s *ecdhScheme) Name() string          { return s.name }
func (s *ecdhScheme) ID() uint16            { return s.id }
func (s *ecdhScheme) QuantumSafe() bool     { return false }
func (s *ecdhScheme) Hybrid() bool          { return false }
func (s *ecdhScheme) PublicKeySize() int    { return s.pkLen }
func (s *ecdhScheme) CiphertextSize() int   { return s.pkLen }
func (s *ecdhScheme) SharedSecretSize() int { return s.ssLen }

func (s *ecdhScheme) GenerateKeyPair() (PrivateKey, error) {
	k, err := s.curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &ecdhKey{s: s, k: k}, nil
}

func (s *ecdhScheme) Encapsulate(pk []byte) ([]byte, []byte, error) {
	if len(pk) != s.pkLen {
		return nil, nil, ErrPublicKeySize
	}
	peer, err := s.curve.NewPublicKey(pk)
	if err != nil {
		return nil, nil, err
	}
	eph, err := s.curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ss, err := eph.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	return eph.PublicKey().Bytes(), ss, nil
}

type ecdhKey struct {
	s *ecdhScheme
	k *ecdh.PrivateKey
}

func (k *ecdhKey) Scheme() Scheme    { return k.s }
func (k *ecdhKey) PublicKey() []byte { return k.k.PublicKey().Bytes() }

func (k *ecdhKey) Decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != k.s.pkLen {
		return nil, ErrCiphertextSize
	}
	peer, err := k.s.curve.NewPublicKey(ct)
	if err != nil {
		return nil, err
	}
	return k.k.ECDH(peer)
}
