// Package bench measures the cost of post-quantum key exchange: handshake
// latency, bytes on the wire and TCP segments, for real TLS 1.3 (Go's
// crypto/tls) and for the pqhs demo protocol, over emulated networks.
package bench

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math"
	"math/big"
	"net"
	"sort"
	"time"
)

// MSS is the TCP maximum segment size used to estimate packets per flight.
const MSS = 1460

// Category classifies a configuration for charts.
type Category string

const (
	Classical Category = "classical"
	HybridKEX Category = "hybrid-kex"
	FullPQ    Category = "full-pq"
)

// Result is one configuration measured on one network profile.
type Result struct {
	Protocol   string   `json:"protocol"` // "tls1.3" or "pqhs"
	Name       string   `json:"name"`
	KEX        string   `json:"kex"`
	Auth       string   `json:"auth"`
	Category   Category `json:"category"`
	Profile    string   `json:"profile"`
	N          int      `json:"n"`
	MeanMs     float64  `json:"mean_ms"`
	P50Ms      float64  `json:"p50_ms"`
	P95Ms      float64  `json:"p95_ms"`
	P99Ms      float64  `json:"p99_ms"`
	MinMs      float64  `json:"min_ms"`
	ClientSent int      `json:"client_to_server_bytes"`
	ServerSent int      `json:"server_to_client_bytes"`
	TotalBytes int      `json:"total_bytes"`
	// First flight of each side, the ones that grow with PQ.
	ClientHelloBytes  int  `json:"client_hello_bytes"`
	ServerFlightBytes int  `json:"server_flight_bytes"`
	ClientHelloSegs   int  `json:"client_hello_segments"`
	ServerFlightSegs  int  `json:"server_flight_segments"`
	RoundTrips        int  `json:"round_trips"`
	HelloRetry        bool `json:"hello_retry,omitempty"`
}

func stats(r *Result, d []time.Duration) {
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	ms := func(x time.Duration) float64 { return float64(x) / 1e6 }
	pct := func(p float64) float64 {
		i := int(math.Ceil(p*float64(len(d)))) - 1
		return ms(d[max(0, min(i, len(d)-1))])
	}
	var sum time.Duration
	for _, x := range d {
		sum += x
	}
	r.N = len(d)
	r.MeanMs = ms(sum) / float64(len(d))
	r.P50Ms, r.P95Ms, r.P99Ms, r.MinMs = pct(.5), pct(.95), pct(.99), ms(d[0])
}

func segs(n int) int { return (n + MSS - 1) / MSS }

// --- certificates ---

// CertKind names the server authentication algorithm.
type CertKind string

const (
	CertECDSA   CertKind = "ECDSA-P256"
	CertRSA     CertKind = "RSA-2048"
	CertEd25519 CertKind = "Ed25519"
	CertMLDSA44 CertKind = "ML-DSA-44"
	CertMLDSA65 CertKind = "ML-DSA-65"
	CertMLDSA87 CertKind = "ML-DSA-87"
)

func newKey(k CertKind) (crypto.Signer, error) {
	switch k {
	case CertECDSA:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case CertRSA:
		return rsa.GenerateKey(rand.Reader, 2048)
	case CertEd25519:
		_, s, err := ed25519.GenerateKey(rand.Reader)
		return s, err
	case CertMLDSA44:
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case CertMLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case CertMLDSA87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, fmt.Errorf("unknown cert kind %s", k)
}

// Chain is root -> intermediate -> leaf, all with the same algorithm, the
// way a real deployment sends leaf + intermediate.
type Chain struct {
	TLS   tls.Certificate
	Roots *x509.CertPool
	Bytes int // DER bytes the server sends (leaf + intermediate)
}

var chainCache = map[CertKind]*Chain{}

// MakeChain builds (and caches) a three-level chain for a key type.
func MakeChain(k CertKind) (*Chain, error) {
	if c, ok := chainCache[k]; ok {
		return c, nil
	}
	mk := func(cn string, isCA bool, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, crypto.Signer, error) {
		key, err := newKey(k)
		if err != nil {
			return nil, nil, err
		}
		serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
		t := &x509.Certificate{
			SerialNumber: serial, Subject: pkix.Name{CommonName: cn, Organization: []string{"pqbench"}},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
			BasicConstraintsValid: true, IsCA: isCA,
		}
		if isCA {
			t.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
		} else {
			t.KeyUsage = x509.KeyUsageDigitalSignature
			t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			t.DNSNames = []string{"bench.local"}
		}
		if parent == nil {
			parent, parentKey = t, key
		}
		der, err := x509.CreateCertificate(rand.Reader, t, parent, key.Public(), parentKey)
		if err != nil {
			return nil, nil, err
		}
		c, err := x509.ParseCertificate(der)
		return c, key, err
	}
	root, rootKey, err := mk("pqbench root "+string(k), true, nil, nil)
	if err != nil {
		return nil, err
	}
	inter, interKey, err := mk("pqbench intermediate "+string(k), true, root, rootKey)
	if err != nil {
		return nil, err
	}
	leaf, leafKey, err := mk("bench.local", false, inter, interKey)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	c := &Chain{
		TLS:   tls.Certificate{Certificate: [][]byte{leaf.Raw, inter.Raw}, PrivateKey: leafKey, Leaf: leaf},
		Roots: pool, Bytes: len(leaf.Raw) + len(inter.Raw),
	}
	chainCache[k] = c
	return c, nil
}

// --- TLS 1.3 ---

// TLSConfig is one TLS configuration to measure.
type TLSConfig struct {
	Name     string
	Group    tls.CurveID
	Cert     CertKind
	Category Category
}

// DefaultTLSConfigs covers classical, hybrid-KEX and fully post-quantum TLS.
var DefaultTLSConfigs = []TLSConfig{
	{"X25519 + ECDSA-P256", tls.X25519, CertECDSA, Classical},
	{"P-256 + ECDSA-P256", tls.CurveP256, CertECDSA, Classical},
	{"X25519 + RSA-2048", tls.X25519, CertRSA, Classical},
	{"X25519MLKEM768 + ECDSA-P256", tls.X25519MLKEM768, CertECDSA, HybridKEX},
	{"SecP256r1MLKEM768 + ECDSA-P256", tls.SecP256r1MLKEM768, CertECDSA, HybridKEX},
	{"X25519MLKEM768 + RSA-2048", tls.X25519MLKEM768, CertRSA, HybridKEX},
	{"MLKEM1024 + ECDSA-P256", tls.MLKEM1024, CertECDSA, HybridKEX},
	{"X25519MLKEM768 + ML-DSA-44", tls.X25519MLKEM768, CertMLDSA44, FullPQ},
	{"X25519MLKEM768 + ML-DSA-65", tls.X25519MLKEM768, CertMLDSA65, FullPQ},
	{"X25519MLKEM768 + ML-DSA-87", tls.X25519MLKEM768, CertMLDSA87, FullPQ},
}

// RunTLS measures n full TLS 1.3 handshakes (no resumption) for cfg.
func RunTLS(cfg TLSConfig, n, warmup int) (Result, error) {
	chain, err := MakeChain(cfg.Cert)
	if err != nil {
		return Result{}, err
	}
	srvCfg := &tls.Config{Certificates: []tls.Certificate{chain.TLS}, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{cfg.Group}, SessionTicketsDisabled: true}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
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
				c.(*tls.Conn).Handshake()
				buf := make([]byte, 1)
				c.Read(buf) // wait for the client to hang up
				c.Close()
			}()
		}
	}()
	addr := ln.Addr().String()
	cliCfg := &tls.Config{ServerName: "bench.local", RootCAs: chain.Roots, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{cfg.Group}}

	res := Result{Protocol: "tls1.3", Name: cfg.Name, KEX: cfg.Group.String(), Auth: string(cfg.Cert),
		Category: cfg.Category, Profile: "loopback"}
	var times []time.Duration
	for i := 0; i < warmup+n; i++ {
		raw, err := net.Dial("tcp", addr)
		if err != nil {
			return res, err
		}
		cc := &countingConn{Conn: raw}
		tc := tls.Client(cc, cliCfg)
		start := time.Now()
		err = tc.Handshake()
		el := time.Since(start)
		if err != nil {
			raw.Close()
			return res, fmt.Errorf("%s: %w", cfg.Name, err)
		}
		if st := tc.ConnectionState(); st.CurveID != cfg.Group {
			raw.Close()
			return res, fmt.Errorf("%s: negotiated %s", cfg.Name, st.CurveID)
		}
		raw.Close()
		if i < warmup {
			continue
		}
		times = append(times, el)
		if i == warmup {
			res.ClientSent, res.ServerSent = cc.sent, cc.recv
			res.TotalBytes = cc.sent + cc.recv
			if len(cc.flights) > 0 {
				res.ClientHelloBytes = cc.flights[0].Bytes
			}
			if len(cc.flights) > 1 {
				res.ServerFlightBytes = cc.flights[1].Bytes
			}
			res.RoundTrips = len(cc.flights) / 2
		}
	}
	res.ClientHelloSegs, res.ServerFlightSegs = segs(res.ClientHelloBytes), segs(res.ServerFlightBytes)
	stats(&res, times)
	return res, nil
}
