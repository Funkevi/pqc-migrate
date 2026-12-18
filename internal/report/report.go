// Package report turns scan findings into migration reports:
// JSON (machine-readable), Markdown (the migration plan), SARIF (GitHub code
// scanning) and HTML (a self-contained dashboard).
package report

import (
	"encoding/json"
	"io"
	"sort"
	"time"

	"pqcmigrate/internal/scan"
)

const (
	ToolName    = "pqscan"
	ToolVersion = "1.0.0"
	ToolURI     = "https://github.com/Funkevi/pqc-migrate"
)

// Report is everything one pqscan run produced.
type Report struct {
	Tool      string           `json:"tool"`
	Version   string           `json:"version"`
	Generated time.Time        `json:"generated"`
	Targets   []string         `json:"targets"`
	Code      *scan.Stats      `json:"code_stats,omitempty"`
	TLS       []scan.TLSReport `json:"tls,omitempty"`
	SSH       []scan.SSHReport `json:"ssh,omitempty"`
	Summary   Summary          `json:"summary"`
	Findings  []scan.Finding   `json:"findings"`
}

// Summary aggregates findings for the executive view.
type Summary struct {
	Total            int            `json:"total"`
	Actionable       int            `json:"actionable"` // not already quantum-safe
	BySeverity       map[string]int `json:"by_severity"`
	ByQuantum        map[string]int `json:"by_quantum"`
	ByAlgorithm      map[string]int `json:"by_algorithm"`
	BySource         map[string]int `json:"by_source"`
	ByWave           map[int]int    `json:"by_wave"`
	InTests          int            `json:"in_tests"`
	KeyExchangeTotal int            `json:"key_exchange_total"`
	KeyExchangePQ    int            `json:"key_exchange_pq"`
	// ReadinessScore is the share of cryptographic uses already quantum-safe,
	// weighting key exchange double because it is exposed to
	// harvest-now-decrypt-later today. 0-100.
	ReadinessScore int `json:"readiness_score"`
}

// New builds a report and its summary.
func New(targets []string, findings []scan.Finding) *Report {
	scan.SortFindings(findings)
	r := &Report{Tool: ToolName, Version: ToolVersion, Generated: time.Now().UTC(), Targets: targets, Findings: findings}
	if r.Findings == nil {
		r.Findings = []scan.Finding{}
	}
	r.Summary = Summarize(findings)
	return r
}

// Summarize counts findings. Unreachable endpoints are not crypto uses and
// are left out of the score.
func Summarize(fs []scan.Finding) Summary {
	s := Summary{BySeverity: map[string]int{}, ByQuantum: map[string]int{}, ByAlgorithm: map[string]int{},
		BySource: map[string]int{}, ByWave: map[int]int{}}
	var safeW, totalW float64
	for _, f := range fs {
		s.Total++
		s.BySeverity[f.Severity.String()]++
		s.ByQuantum[string(f.Quantum)]++
		s.BySource[string(f.Source)]++
		if f.Algorithm != "" {
			s.ByAlgorithm[f.Algorithm]++
		}
		s.ByWave[f.Wave()]++
		if f.InTest {
			s.InTests++
		}
		safe := f.Quantum == scan.Safe || f.Quantum == scan.Hybrid
		if !safe {
			s.Actionable++
		}
		if f.Quantum == scan.Unknown {
			continue
		}
		w := 1.0
		if f.Usage == scan.KeyExchange || f.Usage == scan.Protocol {
			s.KeyExchangeTotal++
			if safe {
				s.KeyExchangePQ++
			}
			w = 2
		}
		if f.InTest {
			w *= 0.25
		}
		totalW += w
		if safe {
			safeW += w
		}
	}
	if totalW > 0 {
		s.ReadinessScore = int(100*safeW/totalW + 0.5)
	} else {
		s.ReadinessScore = 100
	}
	return s
}

// WriteJSON writes the full report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

type kv struct {
	Key   string
	Count int
}

func sortedCounts(m map[string]int) []kv {
	out := make([]kv, 0, len(m))
	for k, v := range m {
		out = append(out, kv{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// Wave titles and explanations, shared by the Markdown and HTML writers.
var Waves = []struct {
	N           int
	Title, Text string
}{
	{1, "Wave 1: key exchange in transit", "Recorded traffic protected by classical key exchange can be decrypted once a cryptographically relevant quantum computer exists (harvest now, decrypt later). Move TLS, SSH and VPN key exchange to hybrid X25519MLKEM768 first."},
	{2, "Wave 2: long-lived keys, certificates and encrypted data", "Certificates and keys that outlive 2030, and data encrypted with RSA/ECDH key transport, need re-issuing or re-encryption with ML-KEM / ML-DSA."},
	{3, "Wave 3: signatures and authentication", "Signatures can only be forged once a quantum computer exists, so they are less urgent, but the code paths must become algorithm-agile before ML-DSA / SLH-DSA roll-out."},
	{4, "Wave 4: hygiene", "Classically weak or Grover-weakened primitives (SHA-1, 3DES, AES-128 for long-term secrets) and items to check by hand."},
}
