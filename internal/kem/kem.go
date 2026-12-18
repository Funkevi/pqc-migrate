// Package kem is the crypto-agility layer of the toolkit.
//
// Every key exchange in the project goes through the Scheme interface and the
// registry, never through a concrete algorithm. Swapping X25519 for ML-KEM-768,
// or for a hybrid of the two, is a configuration change (a name in a list),
// not a code change. That is the property the scanner looks for in other code
// bases, so the demo client and server are built the same way.
package kem

import "errors"

// Scheme is a key-encapsulation mechanism (KEM).
//
// Classical Diffie-Hellman groups are adapted to this interface the same way
// TLS 1.3 uses them: the "ciphertext" is the encapsulator's ephemeral public
// key and the shared secret is the raw DH output.
type Scheme interface {
	// Name is the canonical name, e.g. "X25519MLKEM768".
	Name() string
	// ID is a 16-bit code point. Where one exists it is the IANA TLS
	// NamedGroup value, so IDs mean the same thing here as on the wire in TLS.
	ID() uint16
	// QuantumSafe reports whether recovering the shared secret requires
	// breaking a post-quantum assumption (true for pure PQ and for hybrids).
	QuantumSafe() bool
	// Hybrid reports whether the scheme combines a classical and a PQ KEM.
	Hybrid() bool

	PublicKeySize() int
	CiphertextSize() int
	SharedSecretSize() int

	// GenerateKeyPair creates a fresh decapsulation (private) key.
	GenerateKeyPair() (PrivateKey, error)
	// Encapsulate derives a shared secret for the holder of publicKey and
	// returns it together with the ciphertext to send to them.
	Encapsulate(publicKey []byte) (ciphertext, sharedSecret []byte, err error)
}

// PrivateKey is a decapsulation key.
type PrivateKey interface {
	Scheme() Scheme
	// PublicKey returns the encoded encapsulation key to send to the peer.
	PublicKey() []byte
	// Decapsulate recovers the shared secret from a ciphertext.
	Decapsulate(ciphertext []byte) ([]byte, error)
}

var (
	ErrPublicKeySize  = errors.New("kem: wrong public key length")
	ErrCiphertextSize = errors.New("kem: wrong ciphertext length")
	ErrUnknownScheme  = errors.New("kem: unknown scheme")
)
