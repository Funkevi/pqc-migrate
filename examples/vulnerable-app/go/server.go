// Example: a Go service with typical quantum-vulnerable cryptography.
// Lines marked EXPECT are what pqscan must report; nothing else may match.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	r "crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

// rsa.GenerateKey in a comment must not match.
const doc = "crypto/rsa.GenerateKey in a string must not match"

func keys() {
	k, _ := r.GenerateKey(rand.Reader, 1024) // EXPECT: go-rsa-keygen
	h := sha256.Sum256([]byte("msg"))
	sig, _ := r.SignPKCS1v15(rand.Reader, k, 0, h[:])                                      // EXPECT: go-rsa-signature
	ct, _ := r.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, []byte("secret"), nil) // EXPECT: go-rsa-encryption
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)                               // EXPECT: go-ecdsa
	shared, _ := curve25519.X25519(make([]byte, 32), curve25519.Basepoint)                 // EXPECT: go-x25519
	fmt.Println(sig, ct, ek, shared, doc)
}

func legacyTLS() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS12,                         // EXPECT: go-tls-max-version-below-13
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, // EXPECT: go-tls-classical-curve-preferences
		CipherSuites: []uint16{
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256, // EXPECT: go-tls-rsa-key-exchange
		},
	}
}

func modernTLS() *tls.Config {
	// Hybrid first: no finding.
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
}

func main() {
	keys()
	_ = legacyTLS()
	_ = modernTLS()
}
