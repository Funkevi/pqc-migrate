package kem

import (
	"bytes"
	"testing"
)

func TestRoundTripAllSchemes(t *testing.T) {
	for _, s := range All() {
		t.Run(s.Name(), func(t *testing.T) {
			sk, err := s.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			pk := sk.PublicKey()
			if len(pk) != s.PublicKeySize() {
				t.Fatalf("public key %d bytes, scheme says %d", len(pk), s.PublicKeySize())
			}
			ct, ss1, err := s.Encapsulate(pk)
			if err != nil {
				t.Fatal(err)
			}
			if len(ct) != s.CiphertextSize() {
				t.Fatalf("ciphertext %d bytes, scheme says %d", len(ct), s.CiphertextSize())
			}
			if len(ss1) != s.SharedSecretSize() {
				t.Fatalf("secret %d bytes, scheme says %d", len(ss1), s.SharedSecretSize())
			}
			ss2, err := sk.Decapsulate(ct)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(ss1, ss2) {
				t.Fatal("shared secrets differ")
			}
		})
	}
}

// The TLS hybrid groups have fixed sizes (draft-ietf-tls-ecdhe-mlkem).
// Matching them shows our wire format is the TLS one.
func TestTLSHybridWireSizes(t *testing.T) {
	cases := []struct {
		s          Scheme
		pk, ct, ss int
	}{
		{X25519MLKEM768, 1216, 1120, 64},
		{SecP256r1MLKEM768, 1249, 1153, 64},
		{SecP384r1MLKEM1024, 1665, 1665, 80},
	}
	for _, c := range cases {
		if c.s.PublicKeySize() != c.pk || c.s.CiphertextSize() != c.ct || c.s.SharedSecretSize() != c.ss {
			t.Errorf("%s: got pk=%d ct=%d ss=%d, want %d/%d/%d", c.s.Name(),
				c.s.PublicKeySize(), c.s.CiphertextSize(), c.s.SharedSecretSize(), c.pk, c.ct, c.ss)
		}
	}
}

// A hybrid must stay secure if either half is broken, so tampering with
// either component's ciphertext has to change the combined secret.
func TestHybridTamperEitherHalf(t *testing.T) {
	for _, s := range []Scheme{X25519MLKEM768, X25519MLKEM768SHA3} {
		sk, _ := s.GenerateKeyPair()
		ct, ss, _ := s.Encapsulate(sk.PublicKey())
		for _, pos := range []int{0, len(ct) - 1} { // first byte = ML-KEM part, last = X25519 part
			bad := bytes.Clone(ct)
			bad[pos] ^= 1
			got, err := sk.Decapsulate(bad)
			if err == nil && bytes.Equal(got, ss) {
				t.Errorf("%s: tampered byte %d left the secret unchanged", s.Name(), pos)
			}
		}
	}
}

func TestParseListAndAliases(t *testing.T) {
	list, err := ParseList("kyber768, x25519+mlkem768 ,P-256")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ML-KEM-768", "X25519MLKEM768", "P256"}
	for i, s := range list {
		if s.Name() != want[i] {
			t.Errorf("item %d: got %s want %s", i, s.Name(), want[i])
		}
	}
	if _, err := ParseList("x25519,X25519"); err == nil {
		t.Error("duplicate not rejected")
	}
	if _, err := ParseList("rsa"); err == nil {
		t.Error("unknown scheme not rejected")
	}
	if s, ok := ByID(0x11ec); !ok || s != X25519MLKEM768 {
		t.Error("lookup by TLS code point failed")
	}
}

func BenchmarkSchemes(b *testing.B) {
	for _, s := range All() {
		sk, _ := s.GenerateKeyPair()
		pk := sk.PublicKey()
		ct, _, _ := s.Encapsulate(pk)
		b.Run(s.Name()+"/keygen", func(b *testing.B) {
			for b.Loop() {
				s.GenerateKeyPair()
			}
		})
		b.Run(s.Name()+"/encaps", func(b *testing.B) {
			for b.Loop() {
				s.Encapsulate(pk)
			}
		})
		b.Run(s.Name()+"/decaps", func(b *testing.B) {
			for b.Loop() {
				sk.Decapsulate(ct)
			}
		})
	}
}
