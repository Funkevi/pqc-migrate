package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"pqcmigrate/internal/scan"
)

func sample() *Report {
	fs := []scan.Finding{
		{RuleID: "tls-classical-key-exchange", Source: scan.SourceTLS, Target: "a:443", Algorithm: "X25519", Usage: scan.KeyExchange, Severity: scan.Critical},
		{RuleID: "go-rsa-keygen", Source: scan.SourceCode, Target: "x.go", Line: 3, Algorithm: "RSA", Usage: scan.KeyGeneration, Message: "<script>alert(1)</script>"},
		{RuleID: "certificate-public-key", Source: scan.SourceCert, Target: "c.crt", Line: 1, Algorithm: "ML-DSA", Usage: scan.Certificate},
		{RuleID: "tls-pq-key-exchange", Source: scan.SourceTLS, Target: "b:443", Algorithm: "Hybrid KEM", Usage: scan.KeyExchange},
	}
	for i := range fs {
		scan.Assess(&fs[i])
	}
	return New([]string{"."}, fs)
}

func TestSummary(t *testing.T) {
	s := sample().Summary
	if s.Total != 4 || s.Actionable != 2 || s.KeyExchangeTotal != 2 || s.KeyExchangePQ != 1 {
		t.Errorf("summary %+v", s)
	}
	// weights: kex 2+2, others 1+1 -> safe = 2 (hybrid kex) + 1 (ML-DSA) = 3 of 6
	if s.ReadinessScore != 50 {
		t.Errorf("score %d, want 50", s.ReadinessScore)
	}
	if s.ByWave[1] != 1 || s.ByWave[0] != 2 {
		t.Errorf("waves %+v", s.ByWave)
	}
}

func TestWriters(t *testing.T) {
	r := sample()
	var b bytes.Buffer
	if err := r.WriteJSON(&b); err != nil || !json.Valid(b.Bytes()) {
		t.Fatalf("json: %v", err)
	}
	b.Reset()
	if err := r.WriteSARIF(&b); err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(b.Bytes(), &sarif); err != nil || sarif["version"] != "2.1.0" {
		t.Fatalf("sarif: %v", err)
	}
	if !strings.Contains(b.String(), `"startLine": 3`) || !strings.Contains(b.String(), "tls://a:443") {
		t.Error("sarif locations missing")
	}
	b.Reset()
	r.WriteMarkdown(&b)
	for _, want := range []string{"Quantum readiness score | **50 / 100**", "Wave 1", "x.go:3"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	b.Reset()
	if err := r.WriteHTML(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "<script>alert(1)</script>") {
		t.Error("HTML report does not escape finding text")
	}
}
