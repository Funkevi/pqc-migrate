package bench

import (
	"bytes"
	"strings"
	"testing"
)

func TestTLSHybridIsBiggerThanClassical(t *testing.T) {
	c, err := RunTLS(DefaultTLSConfigs[0], 3, 1) // X25519 + ECDSA
	if err != nil {
		t.Fatal(err)
	}
	h, err := RunTLS(DefaultTLSConfigs[3], 3, 1) // X25519MLKEM768 + ECDSA
	if err != nil {
		t.Fatal(err)
	}
	// ML-KEM-768 adds a 1184 B encapsulation key to the ClientHello and a
	// 1088 B ciphertext to the server flight (ECDSA signature sizes vary by a few bytes).
	if d := h.ClientHelloBytes - c.ClientHelloBytes; d < 1184-8 || d > 1184+64 {
		t.Errorf("ClientHello grew by %d bytes", d)
	}
	if d := h.ServerFlightBytes - c.ServerFlightBytes; d < 1088-8 || d > 1088+64 {
		t.Errorf("server flight grew by %d bytes", d)
	}
	if c.RoundTrips != 1 || h.RoundTrips != 1 {
		t.Errorf("round trips %d / %d", c.RoundTrips, h.RoundTrips)
	}
}

func TestFullPQChain(t *testing.T) {
	r, err := RunTLS(TLSConfig{"X25519MLKEM768 + ML-DSA-65", 4588, CertMLDSA65, FullPQ}, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	// Two ML-DSA-65 certificates (1952 B key + 3309 B signature each) plus
	// a 3309 B CertificateVerify signature.
	if r.ServerFlightBytes < 2*(1952+3309)+3309 {
		t.Errorf("server flight only %d bytes", r.ServerFlightBytes)
	}
}

func TestPQHSAndCharts(t *testing.T) {
	var rs []Result
	for _, c := range DefaultPQHSConfigs() {
		r, err := RunPQHS(c, 2, 1)
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, r)
	}
	if hrr := rs[len(rs)-1]; !hrr.HelloRetry || hrr.RoundTrips != 2 {
		t.Errorf("HRR config: %+v", hrr)
	}
	rep := &Report{PQHS: rs, TLS: rs[:2], KEMs: []KEMResult{{Scheme: "X25519", TotalUs: 10}}}
	var b bytes.Buffer
	rep.BytesChart(&b)
	rep.LatencyChart(&b)
	rep.KEMChart(&b)
	rep.WriteMarkdown(&b)
	if strings.Count(b.String(), "<svg") != 3 {
		t.Error("expected three SVG charts")
	}
}
