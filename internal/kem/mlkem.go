package kem

import "crypto/mlkem"

// ML-KEM (FIPS 203) from the Go standard library.

type mlkemScheme struct {
	name     string
	id       uint16
	pkLen    int
	ctLen    int
	generate func(s *mlkemScheme) (PrivateKey, error)
	encaps   func(pk []byte) ([]byte, []byte, error)
}

var (
	// MLKEM768 (TLS NamedGroup 0x0201), NIST security category 3.
	MLKEM768 Scheme = &mlkemScheme{
		name: "ML-KEM-768", id: 0x0201,
		pkLen: mlkem.EncapsulationKeySize768, ctLen: mlkem.CiphertextSize768,
		generate: func(s *mlkemScheme) (PrivateKey, error) {
			dk, err := mlkem.GenerateKey768()
			if err != nil {
				return nil, err
			}
			return &mlkemKey{s: s, pk: dk.EncapsulationKey().Bytes(), decaps: dk.Decapsulate}, nil
		},
		encaps: func(pk []byte) ([]byte, []byte, error) {
			ek, err := mlkem.NewEncapsulationKey768(pk)
			if err != nil {
				return nil, nil, err
			}
			ss, ct := ek.Encapsulate()
			return ct, ss, nil
		},
	}

	// MLKEM1024 (TLS NamedGroup 0x0202), NIST security category 5.
	MLKEM1024 Scheme = &mlkemScheme{
		name: "ML-KEM-1024", id: 0x0202,
		pkLen: mlkem.EncapsulationKeySize1024, ctLen: mlkem.CiphertextSize1024,
		generate: func(s *mlkemScheme) (PrivateKey, error) {
			dk, err := mlkem.GenerateKey1024()
			if err != nil {
				return nil, err
			}
			return &mlkemKey{s: s, pk: dk.EncapsulationKey().Bytes(), decaps: dk.Decapsulate}, nil
		},
		encaps: func(pk []byte) ([]byte, []byte, error) {
			ek, err := mlkem.NewEncapsulationKey1024(pk)
			if err != nil {
				return nil, nil, err
			}
			ss, ct := ek.Encapsulate()
			return ct, ss, nil
		},
	}
)

func (s *mlkemScheme) Name() string          { return s.name }
func (s *mlkemScheme) ID() uint16            { return s.id }
func (s *mlkemScheme) QuantumSafe() bool     { return true }
func (s *mlkemScheme) Hybrid() bool          { return false }
func (s *mlkemScheme) PublicKeySize() int    { return s.pkLen }
func (s *mlkemScheme) CiphertextSize() int   { return s.ctLen }
func (s *mlkemScheme) SharedSecretSize() int { return mlkem.SharedKeySize }

func (s *mlkemScheme) GenerateKeyPair() (PrivateKey, error) { return s.generate(s) }

func (s *mlkemScheme) Encapsulate(pk []byte) ([]byte, []byte, error) {
	if len(pk) != s.pkLen {
		return nil, nil, ErrPublicKeySize
	}
	return s.encaps(pk)
}

type mlkemKey struct {
	s      *mlkemScheme
	pk     []byte
	decaps func([]byte) ([]byte, error)
}

func (k *mlkemKey) Scheme() Scheme    { return k.s }
func (k *mlkemKey) PublicKey() []byte { return k.pk }

func (k *mlkemKey) Decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != k.s.ctLen {
		return nil, ErrCiphertextSize
	}
	return k.decaps(ct)
}
