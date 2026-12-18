//go:build liboqs

// Optional liboqs (Open Quantum Safe) back end.
//
// Build with:  CGO_ENABLED=1 go build -tags liboqs ./...
// It needs a C compiler and liboqs installed (headers + library on the
// include/library path). It registers extra KEMs under "oqs:" names, such as
// oqs:HQC-128, oqs:FrodoKEM-640-AES and oqs:BIKE-L1, through the same
// registry as the built-in schemes. That is the agility point: the demo
// client and server can use them by name with no other code change.
//
// The default build does not use this file: Go's standard library already
// provides ML-KEM, so liboqs is only needed for the extra algorithms.

package kem

/*
#cgo LDFLAGS: -loqs
#include <stdlib.h>
#include <oqs/oqs.h>
*/
import "C"

import (
	"errors"
	"runtime"
	"unsafe"
)

type oqsScheme struct {
	name, alg string
	id        uint16
	pk, sk    int
	ct, ss    int
}

// RegisterOQS registers a liboqs KEM under "oqs:<alg>" with a private-use id.
func RegisterOQS(alg string, id uint16) error {
	calg := C.CString(alg)
	defer C.free(unsafe.Pointer(calg))
	k := C.OQS_KEM_new(calg)
	if k == nil {
		return errors.New("liboqs: algorithm not enabled: " + alg)
	}
	defer C.OQS_KEM_free(k)
	Register(&oqsScheme{name: "oqs:" + alg, alg: alg, id: id,
		pk: int(k.length_public_key), sk: int(k.length_secret_key),
		ct: int(k.length_ciphertext), ss: int(k.length_shared_secret)})
	return nil
}

func init() {
	// Code points 0xFE10.. are private-use within this toolkit.
	for i, alg := range []string{"HQC-128", "BIKE-L1", "FrodoKEM-640-AES", "Classic-McEliece-348864"} {
		_ = RegisterOQS(alg, 0xfe10+uint16(i)) // skip algorithms this liboqs build lacks
	}
}

func (s *oqsScheme) Name() string          { return s.name }
func (s *oqsScheme) ID() uint16            { return s.id }
func (s *oqsScheme) QuantumSafe() bool     { return true }
func (s *oqsScheme) Hybrid() bool          { return false }
func (s *oqsScheme) PublicKeySize() int    { return s.pk }
func (s *oqsScheme) CiphertextSize() int   { return s.ct }
func (s *oqsScheme) SharedSecretSize() int { return s.ss }

func (s *oqsScheme) with(f func(k *C.OQS_KEM) C.OQS_STATUS) error {
	calg := C.CString(s.alg)
	defer C.free(unsafe.Pointer(calg))
	k := C.OQS_KEM_new(calg)
	if k == nil {
		return errors.New("liboqs: OQS_KEM_new failed")
	}
	defer C.OQS_KEM_free(k)
	if f(k) != C.OQS_SUCCESS {
		return errors.New("liboqs: operation failed for " + s.alg)
	}
	return nil
}

func cbuf(b []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.Pointer(&b[0])) }

func (s *oqsScheme) GenerateKeyPair() (PrivateKey, error) {
	pk, sk := make([]byte, s.pk), make([]byte, s.sk)
	if err := s.with(func(k *C.OQS_KEM) C.OQS_STATUS { return C.OQS_KEM_keypair(k, cbuf(pk), cbuf(sk)) }); err != nil {
		return nil, err
	}
	key := &oqsKey{s: s, pk: pk, sk: sk}
	runtime.SetFinalizer(key, func(k *oqsKey) { clear(k.sk) })
	return key, nil
}

func (s *oqsScheme) Encapsulate(pk []byte) ([]byte, []byte, error) {
	if len(pk) != s.pk {
		return nil, nil, ErrPublicKeySize
	}
	ct, ss := make([]byte, s.ct), make([]byte, s.ss)
	err := s.with(func(k *C.OQS_KEM) C.OQS_STATUS { return C.OQS_KEM_encaps(k, cbuf(ct), cbuf(ss), cbuf(pk)) })
	return ct, ss, err
}

type oqsKey struct {
	s      *oqsScheme
	pk, sk []byte
}

func (k *oqsKey) Scheme() Scheme    { return k.s }
func (k *oqsKey) PublicKey() []byte { return k.pk }

func (k *oqsKey) Decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != k.s.ct {
		return nil, ErrCiphertextSize
	}
	ss := make([]byte, k.s.ss)
	err := k.s.with(func(q *C.OQS_KEM) C.OQS_STATUS { return C.OQS_KEM_decaps(q, cbuf(ss), cbuf(ct), cbuf(k.sk)) })
	return ss, err
}
