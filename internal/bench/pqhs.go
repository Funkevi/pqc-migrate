package bench

import (
	"fmt"
	"net"
	"testing"
	"time"

	"pqcmigrate/internal/kem"
	"pqcmigrate/internal/pqhs"
)

// PQHSConfig is one configuration of the demo protocol.
type PQHSConfig struct {
	Name          string
	ClientSchemes []kem.Scheme // client preference; first gets the key share
	ServerSchemes []kem.Scheme
	Sig           uint16
	Category      Category
}

// DefaultPQHSConfigs compares the KEMs through the same protocol code,
// plus the cost of a HelloRetryRequest (a client guessing wrong).
func DefaultPQHSConfigs() []PQHSConfig {
	one := func(s kem.Scheme) []kem.Scheme { return []kem.Scheme{s} }
	return []PQHSConfig{
		{"X25519 + Ed25519", one(kem.X25519), one(kem.X25519), pqhs.SigEd25519, Classical},
		{"P256 + Ed25519", one(kem.P256), one(kem.P256), pqhs.SigEd25519, Classical},
		{"ML-KEM-768 + Ed25519", one(kem.MLKEM768), one(kem.MLKEM768), pqhs.SigEd25519, HybridKEX},
		{"X25519MLKEM768 + Ed25519", one(kem.X25519MLKEM768), one(kem.X25519MLKEM768), pqhs.SigEd25519, HybridKEX},
		{"X25519MLKEM768-SHA3 + Ed25519", one(kem.X25519MLKEM768SHA3), one(kem.X25519MLKEM768SHA3), pqhs.SigEd25519, HybridKEX},
		{"X25519MLKEM768 + ML-DSA-65", one(kem.X25519MLKEM768), one(kem.X25519MLKEM768), pqhs.SigMLDSA65, FullPQ},
		{"ML-KEM-1024 + ML-DSA-87", one(kem.MLKEM1024), one(kem.MLKEM1024), pqhs.SigMLDSA87, FullPQ},
		{"HRR: X25519 guess -> X25519MLKEM768", []kem.Scheme{kem.X25519, kem.X25519MLKEM768}, one(kem.X25519MLKEM768), pqhs.SigMLDSA65, FullPQ},
	}
}

// RunPQHS measures n pqhs handshakes over TCP.
func RunPQHS(cfg PQHSConfig, n, warmup int) (Result, error) {
	id, err := pqhs.GenerateIdentity(cfg.Sig)
	if err != nil {
		return Result{}, err
	}
	pub, _ := id.PublicKeyDER()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return Result{}, err
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if sc, err := pqhs.Server(c, &pqhs.ServerConfig{Schemes: cfg.ServerSchemes, Identity: id}); err == nil {
					buf := make([]byte, 1)
					sc.Read(buf)
				}
			}()
		}
	}()
	addr := ln.Addr().String()
	res := Result{Protocol: "pqhs", Name: cfg.Name, Auth: pqhs.SignatureName(cfg.Sig), Category: cfg.Category, Profile: "loopback"}
	var times []time.Duration
	for i := 0; i < warmup+n; i++ {
		raw, err := net.Dial("tcp", addr)
		if err != nil {
			return res, err
		}
		cc := &countingConn{Conn: raw}
		start := time.Now()
		c, err := pqhs.Client(cc, &pqhs.ClientConfig{Schemes: cfg.ClientSchemes, ServerKey: pub})
		el := time.Since(start)
		raw.Close()
		if err != nil {
			return res, fmt.Errorf("%s: %w", cfg.Name, err)
		}
		if i < warmup {
			continue
		}
		times = append(times, el)
		if i == warmup {
			st := c.State()
			res.KEX = st.Scheme.Name()
			res.ClientSent, res.ServerSent, res.TotalBytes = cc.sent, cc.recv, cc.sent+cc.recv
			res.HelloRetry, res.RoundTrips = st.HelloRetry, st.RoundTrips()
			if len(cc.flights) > 0 {
				res.ClientHelloBytes = cc.flights[0].Bytes
			}
			if len(cc.flights) > 1 {
				res.ServerFlightBytes = cc.flights[len(cc.flights)-2].Bytes // the flight carrying ServerHello
			}
		}
	}
	res.ClientHelloSegs, res.ServerFlightSegs = segs(res.ClientHelloBytes), segs(res.ServerFlightBytes)
	stats(&res, times)
	return res, nil
}

// KEMResult is a micro-benchmark of one KEM's raw operations.
type KEMResult struct {
	Scheme    string  `json:"scheme"`
	Hybrid    bool    `json:"hybrid"`
	PQ        bool    `json:"quantum_safe"`
	PK        int     `json:"public_key_bytes"`
	CT        int     `json:"ciphertext_bytes"`
	KeygenUs  float64 `json:"keygen_us"`
	EncapsUs  float64 `json:"encaps_us"`
	DecapsUs  float64 `json:"decaps_us"`
	TotalUs   float64 `json:"total_us"`
	WireBytes int     `json:"wire_bytes"`
}

// RunKEMs times keygen, encapsulation and decapsulation for every scheme.
func RunKEMs() []KEMResult {
	var out []KEMResult
	for _, s := range kem.All() {
		sk, _ := s.GenerateKeyPair()
		pk := sk.PublicKey()
		ct, _, _ := s.Encapsulate(pk)
		us := func(f func()) float64 {
			r := testing.Benchmark(func(b *testing.B) {
				for b.Loop() {
					f()
				}
			})
			return float64(r.NsPerOp()) / 1e3
		}
		k := KEMResult{Scheme: s.Name(), Hybrid: s.Hybrid(), PQ: s.QuantumSafe(), PK: s.PublicKeySize(), CT: s.CiphertextSize(),
			KeygenUs: us(func() { s.GenerateKeyPair() }),
			EncapsUs: us(func() { s.Encapsulate(pk) }),
			DecapsUs: us(func() { sk.Decapsulate(ct) })}
		k.TotalUs = k.KeygenUs + k.EncapsUs + k.DecapsUs
		k.WireBytes = k.PK + k.CT
		out = append(out, k)
	}
	return out
}
