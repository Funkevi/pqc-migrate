// Package scan finds quantum-vulnerable cryptography in source code,
// certificates and keys, TLS endpoints and SSH configurations.
package scan

import (
	"fmt"
	"sort"
	"strings"
)

// Severity orders findings for the migration plan.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	return [...]string{"info", "low", "medium", "high", "critical"}[s]
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	*s = v
	return err
}

// ParseSeverity accepts the names above plus Semgrep's ERROR/WARNING/INFO.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info", "note":
		return Info, nil
	case "low":
		return Low, nil
	case "medium", "warning", "moderate":
		return Medium, nil
	case "high", "error":
		return High, nil
	case "critical":
		return Critical, nil
	}
	return Info, fmt.Errorf("unknown severity %q", s)
}

// Quantum describes how an algorithm fares against a quantum attacker.
type Quantum string

const (
	// Vulnerable: broken outright by Shor's algorithm (RSA, ECC, DH, DSA).
	Vulnerable Quantum = "vulnerable"
	// Weakened: Grover's algorithm halves the security level (AES-128 etc.).
	Weakened Quantum = "weakened"
	// Safe: built on a post-quantum assumption (ML-KEM, ML-DSA, SLH-DSA).
	Safe Quantum = "safe"
	// Hybrid: classical + post-quantum, safe while either half holds.
	Hybrid Quantum = "hybrid"
	// Unknown: the tool could not tell (e.g. an encrypted private key).
	Unknown Quantum = "unknown"
)

// Usage is what the algorithm is doing, which drives priority:
// recorded key exchanges can be decrypted later ("harvest now, decrypt
// later"), forged signatures only matter once a quantum computer exists.
type Usage string

const (
	KeyExchange   Usage = "key-exchange"
	Encryption    Usage = "encryption"
	Signature     Usage = "signature"
	KeyGeneration Usage = "key-generation"
	Certificate   Usage = "certificate"
	Protocol      Usage = "protocol-config"
	SymmetricUse  Usage = "symmetric"
	HashUse       Usage = "hash"
)

// Source says which scanner produced a finding.
type Source string

const (
	SourceCode Source = "code"
	SourceCert Source = "certificate"
	SourceKey  Source = "key"
	SourceTLS  Source = "tls"
	SourceSSH  Source = "ssh"
)

// Finding is one use of cryptography worth reporting.
type Finding struct {
	RuleID      string            `json:"rule_id"`
	Source      Source            `json:"source"`
	Target      string            `json:"target"` // file path or host:port
	Line        int               `json:"line,omitempty"`
	Column      int               `json:"column,omitempty"`
	Language    string            `json:"language,omitempty"`
	Algorithm   string            `json:"algorithm"`
	KeySize     int               `json:"key_size,omitempty"`
	Usage       Usage             `json:"usage"`
	Quantum     Quantum           `json:"quantum"`
	Severity    Severity          `json:"severity"`
	Message     string            `json:"message"`
	Evidence    string            `json:"evidence,omitempty"`
	Remediation string            `json:"remediation,omitempty"`
	InTest      bool              `json:"in_test,omitempty"`
	Details     map[string]string `json:"details,omitempty"`

	fixedSeverity bool // set when a rule pins the severity explicitly
	hybridContext bool // the file also implements a post-quantum scheme
}

// Location renders "file:line" or the endpoint.
func (f Finding) Location() string {
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", f.Target, f.Line)
	}
	return f.Target
}

// Wave groups findings into migration phases.
//
//	1: key exchange / encryption in transit (harvest-now-decrypt-later risk)
//	2: long-lived keys and certificates, data encrypted at rest
//	3: signatures and authentication
//	4: hygiene (classically weak or Grover-weakened)
//	0: nothing to do (already quantum-safe)
func (f Finding) Wave() int {
	if f.Quantum == Safe || f.Quantum == Hybrid {
		return 0
	}
	if f.Quantum == Weakened || f.Severity <= Low {
		return 4
	}
	switch f.Usage {
	case KeyExchange, Protocol:
		return 1
	case Encryption:
		if f.Source == SourceTLS || f.Source == SourceSSH {
			return 1
		}
		return 2
	case Certificate, KeyGeneration:
		if f.Severity >= High {
			return 2
		}
		return 3
	}
	return 3
}

// SortFindings orders by severity, then location.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
}

// Dedup removes findings with the same rule, target and line.
func Dedup(fs []Finding) []Finding {
	seen := map[string]bool{}
	out := fs[:0]
	for _, f := range fs {
		k := fmt.Sprintf("%s|%s|%d", f.RuleID, f.Target, f.Line)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}
