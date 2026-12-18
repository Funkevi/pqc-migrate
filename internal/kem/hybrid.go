package kem

import (
	"crypto/sha3"
)

// Combiner turns the two component shared secrets into the hybrid secret.
// a and b are in wire order. pqIndex says which of the two is post-quantum.
type Combiner func(ssA, ssB, ctA, ctB, pkA, pkB []byte, pqIndex int) []byte

// ConcatCombiner is the combiner TLS uses for hybrid groups
// (draft-ietf-tls-ecdhe-mlkem): the secrets are concatenated in wire order
// and the TLS 1.3 key schedule (HKDF over the transcript) does the rest.
// Only use it inside a protocol that hashes the transcript into the key
// derivation, as TLS and the pqhs demo protocol both do.
func ConcatCombiner(ssA, ssB, _, _, _, _ []byte, _ int) []byte {
	out := make([]byte, 0, len(ssA)+len(ssB))
	out = append(out, ssA...)
	return append(out, ssB...)
}

// xwingLabel is the 6-byte domain separator from the X-Wing KEM draft.
var xwingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

// XWingCombiner binds the classical ciphertext and public key into a
// SHA3-256 hash, as in the X-Wing construction:
//
//	ss = SHA3-256(ss_PQ || ss_classical || ct_classical || pk_classical || label)
//
// The result is safe to use as a key on its own, without a transcript hash.
// (Key generation here is not X-Wing's seed-based derivation, so this is
// "X-Wing-style", not wire-compatible X-Wing.)
func XWingCombiner(ssA, ssB, ctA, ctB, pkA, pkB []byte, pqIndex int) []byte {
	ssPQ, ssC, ctC, pkC := ssA, ssB, ctB, pkB
	if pqIndex == 1 {
		ssPQ, ssC, ctC, pkC = ssB, ssA, ctA, pkA
	}
	h := sha3.New256()
	h.Write(ssPQ)
	h.Write(ssC)
	h.Write(ctC)
	h.Write(pkC)
	h.Write(xwingLabel)
	return h.Sum(nil)
}

// hybrid combines two KEMs. Public keys and ciphertexts are the
// concatenation of the components in wire order.
type hybrid struct {
	name     string
	id       uint16
	a, b     Scheme
	pqIndex  int
	combine  Combiner
	ssLength int
}

// NewHybrid builds a hybrid KEM from two components given in wire order.
// Exactly one component should be post-quantum.
func NewHybrid(name string, id uint16, a, b Scheme, combine Combiner, ssLength int) Scheme {
	pq := 0
	if !a.QuantumSafe() {
		pq = 1
	}
	return &hybrid{name: name, id: id, a: a, b: b, pqIndex: pq, combine: combine, ssLength: ssLength}
}

var (
	// X25519MLKEM768 is the hybrid used by Chrome, Firefox, Cloudflare and
	// Go's crypto/tls (TLS NamedGroup 0x11EC). ML-KEM comes first on the wire.
	X25519MLKEM768 = NewHybrid("X25519MLKEM768", 0x11ec, MLKEM768, X25519, ConcatCombiner, 64)
	// SecP256r1MLKEM768 (TLS NamedGroup 0x11EB). The ECDH share comes first.
	SecP256r1MLKEM768 = NewHybrid("SecP256r1MLKEM768", 0x11eb, P256, MLKEM768, ConcatCombiner, 64)
	// SecP384r1MLKEM1024 (TLS NamedGroup 0x11ED), for CNSA 2.0-style profiles.
	SecP384r1MLKEM1024 = NewHybrid("SecP384r1MLKEM1024", 0x11ed, P384, MLKEM1024, ConcatCombiner, 80)
	// X25519MLKEM768SHA3 is the same pair with the X-Wing-style combiner,
	// usable as a stand-alone KEM. 0xFExx is a private-use code point.
	X25519MLKEM768SHA3 = NewHybrid("X25519MLKEM768-SHA3", 0xfe01, MLKEM768, X25519, XWingCombiner, 32)
)

func (h *hybrid) Name() string          { return h.name }
func (h *hybrid) ID() uint16            { return h.id }
func (h *hybrid) QuantumSafe() bool     { return true }
func (h *hybrid) Hybrid() bool          { return true }
func (h *hybrid) PublicKeySize() int    { return h.a.PublicKeySize() + h.b.PublicKeySize() }
func (h *hybrid) CiphertextSize() int   { return h.a.CiphertextSize() + h.b.CiphertextSize() }
func (h *hybrid) SharedSecretSize() int { return h.ssLength }

// Components returns the two component schemes in wire order.
func (h *hybrid) Components() (Scheme, Scheme) { return h.a, h.b }

func (h *hybrid) GenerateKeyPair() (PrivateKey, error) {
	ka, err := h.a.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	kb, err := h.b.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	return &hybridKey{h: h, ka: ka, kb: kb}, nil
}

func (h *hybrid) Encapsulate(pk []byte) ([]byte, []byte, error) {
	if len(pk) != h.PublicKeySize() {
		return nil, nil, ErrPublicKeySize
	}
	pkA, pkB := pk[:h.a.PublicKeySize()], pk[h.a.PublicKeySize():]
	ctA, ssA, err := h.a.Encapsulate(pkA)
	if err != nil {
		return nil, nil, err
	}
	ctB, ssB, err := h.b.Encapsulate(pkB)
	if err != nil {
		return nil, nil, err
	}
	ct := append(append(make([]byte, 0, len(ctA)+len(ctB)), ctA...), ctB...)
	return ct, h.combine(ssA, ssB, ctA, ctB, pkA, pkB, h.pqIndex), nil
}

type hybridKey struct {
	h      *hybrid
	ka, kb PrivateKey
}

func (k *hybridKey) Scheme() Scheme { return k.h }

func (k *hybridKey) PublicKey() []byte {
	a, b := k.ka.PublicKey(), k.kb.PublicKey()
	return append(append(make([]byte, 0, len(a)+len(b)), a...), b...)
}

func (k *hybridKey) Decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != k.h.CiphertextSize() {
		return nil, ErrCiphertextSize
	}
	ctA, ctB := ct[:k.h.a.CiphertextSize()], ct[k.h.a.CiphertextSize():]
	ssA, err := k.ka.Decapsulate(ctA)
	if err != nil {
		return nil, err
	}
	ssB, err := k.kb.Decapsulate(ctB)
	if err != nil {
		return nil, err
	}
	return k.h.combine(ssA, ssB, ctA, ctB, k.ka.PublicKey(), k.kb.PublicKey(), k.h.pqIndex), nil
}
