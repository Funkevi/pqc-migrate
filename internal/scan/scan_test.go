package scan

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

const corpus = "../../examples/vulnerable-app"

var expectRE = regexp.MustCompile(`EXPECT:\s*([a-z0-9-]+)`)

// Findings that cannot be marked inline (SSH config, certificates, keys).
var extraExpected = []string{
	"ssh/sshd_config:3:ssh-config-host-key",
	"ssh/sshd_config:4:ssh-config-host-key",
	"ssh/sshd_config:5:ssh-config-kex-classical",
	"ssh/sshd_config:5:ssh-config-kex-weak",
	"ssh/sshd_config:6:ssh-config-weak-signature",
	"ssh/sshd_config:7:ssh-config-signature-algorithms",
	"ssh/sshd_config:8:ssh-config-weak-cipher",
	"ssh/sshd_config:11:ssh-config-kex-removes-pq",
	"ssh/authorized_keys:1:ssh-public-key",
	"ssh/authorized_keys:2:ssh-public-key",
	"certs/api-server.crt:1:certificate-public-key",
	"certs/legacy-root-ca.crt:1:certificate-public-key",
	"certs/pq-service.crt:1:certificate-public-key",
	"certs/mlkem768-public.pem:1:public-key",
	"certs/signing-ed25519.pub.pem:1:public-key",
}

func loadExpected(t *testing.T) map[string]bool {
	want := map[string]bool{}
	err := filepath.Walk(corpus, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(corpus, p)
		rel = filepath.ToSlash(rel)
		data, _ := os.ReadFile(p)
		for i, line := range strings.Split(string(data), "\n") {
			for _, m := range expectRE.FindAllStringSubmatch(line, -1) {
				want[fmt.Sprintf("%s:%d:%s", rel, i+1, m[1])] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range extraExpected {
		want[e] = true
	}
	return want
}

// TestCorpusPrecisionRecall scans the labelled example app and requires
// every EXPECT marker to be found and nothing else to be reported.
func TestCorpusPrecisionRecall(t *testing.T) {
	rs, err := LoadRules()
	if err != nil {
		t.Fatal(err)
	}
	findings, stats, err := ScanPath(corpus, CodeOptions{Rules: rs})
	if err != nil {
		t.Fatal(err)
	}
	want := loadExpected(t)
	got := map[string]Finding{}
	for _, f := range findings {
		got[fmt.Sprintf("%s:%d:%s", f.Target, f.Line, f.RuleID)] = f
	}
	var fn, fp []string
	for k := range want {
		if _, ok := got[k]; !ok {
			fn = append(fn, k)
		}
	}
	for k, f := range got {
		if !want[k] {
			fp = append(fp, k+"  ("+f.Evidence+")")
		}
	}
	sort.Strings(fn)
	sort.Strings(fp)
	for _, k := range fn {
		t.Errorf("missed: %s", k)
	}
	for _, k := range fp {
		t.Errorf("unexpected: %s", k)
	}
	tp := len(want) - len(fn)
	t.Logf("files=%d expected=%d found=%d TP=%d FP=%d FN=%d precision=%.3f recall=%.3f",
		stats.Files, len(want), len(got), tp, len(fp), len(fn),
		float64(tp)/float64(max(1, tp+len(fp))), float64(tp)/float64(max(1, len(want))))
}

func TestCorpusSemantics(t *testing.T) {
	rs, _ := LoadRules()
	findings, _, _ := ScanPath(corpus, CodeOptions{Rules: rs})
	byKey := map[string]Finding{}
	for _, f := range findings {
		byKey[fmt.Sprintf("%s:%s", f.Target, f.RuleID)] = f
	}
	check := func(key string, alg string, q Quantum, minSev Severity) {
		t.Helper()
		f, ok := byKey[key]
		if !ok {
			t.Errorf("%s not found", key)
			return
		}
		if f.Algorithm != alg || f.Quantum != q || f.Severity < minSev {
			t.Errorf("%s: got alg=%s quantum=%s sev=%s, want %s/%s/>=%s", key, f.Algorithm, f.Quantum, f.Severity, alg, q, minSev)
		}
	}
	check("go/server.go:go-rsa-keygen", "RSA", Vulnerable, High) // 1024-bit: classically weak
	check("go/server.go:go-tls-classical-curve-preferences", "ECDH", Vulnerable, High)
	check("certs/pq-service.crt:certificate-public-key", "ML-DSA", Safe, Info)
	check("certs/mlkem768-public.pem:public-key", "ML-KEM", Safe, Info)
	check("certs/legacy-root-ca.crt:certificate-public-key", "RSA", Vulnerable, High) // valid past 2030
	check("java/CryptoService.java:java-keyagreement-classical", "X25519", Vulnerable, High)
	check("go/go.mod:go-godebug-disables-mlkem", "X25519", Vulnerable, Critical)
	if f := byKey["go/server.go:go-rsa-keygen"]; f.KeySize != 1024 {
		t.Errorf("RSA key size: got %d want 1024", f.KeySize)
	}
	if f := byKey["certs/pq-service.crt:certificate-public-key"]; f.Severity != Info {
		t.Errorf("ML-DSA certificate should be info, got %s", f.Severity)
	}
}

func TestYAMLSubset(t *testing.T) {
	src := `
rules:
  - id: a   # comment
    languages: [go, 'c']
    pattern-regex: 'x''y # not a comment'
    nested:
      k: "v\n"
    list:
      - one
      - two
  - id: b
    message: hello: world
`
	v, err := parseYAML(src)
	if err != nil {
		t.Fatal(err)
	}
	rules := v.(map[string]any)["rules"].([]any)
	a := rules[0].(map[string]any)
	if a["id"] != "a" || a["pattern-regex"] != "x'y # not a comment" {
		t.Errorf("rule a: %#v", a)
	}
	if l := a["languages"].([]any); len(l) != 2 || l[1] != "c" {
		t.Errorf("languages: %#v", l)
	}
	if a["nested"].(map[string]any)["k"] != "v\n" {
		t.Errorf("nested: %#v", a["nested"])
	}
	if l := a["list"].([]any); len(l) != 2 || l[1] != "two" {
		t.Errorf("list: %#v", l)
	}
	if rules[1].(map[string]any)["message"] != "hello: world" {
		t.Errorf("rule b: %#v", rules[1])
	}
}

func TestCanonicalAlgorithm(t *testing.T) {
	cases := map[string]string{
		"SHA256withECDSA": "ECDSA", "SHA256withRSA": "RSA", "mlkem768x25519-sha256": "Hybrid KEM",
		"X25519MLKEM768": "Hybrid KEM", "ML-KEM-768": "ML-KEM", "ML-DSA-65": "ML-DSA",
		"ecdh-sha2-nistp256": "ECDH", "curve25519-sha256": "X25519", "ssh-ed25519": "Ed25519",
		"diffie-hellman-group14-sha1": "DH", "DiffieHellman": "DH", "ssh-dss": "DSA", "RS256": "RSA",
		"ES256": "ECDSA", "ECC_NIST_P256": "EC", "secp256k1": "EC", "XDH": "X25519",
		"ECDiffieHellman": "ECDH", "genrsa": "RSA", "sntrup761x25519-sha512@openssh.com": "Hybrid KEM",
	}
	for in, want := range cases {
		if got := CanonicalAlgorithm(in); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
}

// --- live TLS probing against local servers ---

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func serveTLS(t *testing.T, cfg *tls.Config) string {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func rules(fs []Finding) map[string]Finding {
	m := map[string]Finding{}
	for _, f := range fs {
		m[f.RuleID] = f
	}
	return m
}

func TestScanTLSClassicalOnly(t *testing.T) {
	cert, pool := selfSigned(t)
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
	fs, rep := ScanTLS(addr, TLSOptions{ServerName: "localhost", RootCAs: pool, Timeout: 3 * time.Second})
	r := rules(fs)
	f, ok := r["tls-classical-key-exchange"]
	if !ok || f.Severity != Critical {
		t.Fatalf("want critical tls-classical-key-exchange, got %+v", fs)
	}
	if len(rep.PQGroups) != 0 || rep.NegotiatedKEX != "X25519" {
		t.Errorf("report: %+v", rep)
	}
	if !rep.AcceptsTLS12 || r["tls-accepts-tls12"].RuleID == "" {
		t.Errorf("TLS 1.2 acceptance not reported: %+v", rep)
	}
	if !rep.ChainVerified {
		t.Errorf("chain should verify against the test root: %s", rep.VerifyError)
	}
	if _, ok := r["tls-certificate"]; !ok {
		t.Error("certificate not reported")
	}
}

func TestScanTLSHybrid(t *testing.T) {
	cert, pool := selfSigned(t)
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	fs, rep := ScanTLS(addr, TLSOptions{ServerName: "localhost", RootCAs: pool, Timeout: 3 * time.Second})
	r := rules(fs)
	if f, ok := r["tls-pq-key-exchange"]; !ok || f.Quantum != Hybrid || f.Severity != Info {
		t.Fatalf("want info tls-pq-key-exchange, got %+v", fs)
	}
	if rep.NegotiatedKEX != "X25519MLKEM768" || !rep.PQGroups["X25519MLKEM768"] {
		t.Errorf("report: %+v", rep)
	}
	if _, bad := r["tls-classical-key-exchange"]; bad {
		t.Error("hybrid server reported as classical")
	}
	if rep.AcceptsTLS12 {
		t.Error("TLS 1.3-only server reported as accepting 1.2")
	}
}

func TestScanTLSUnreachable(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	fs, rep := ScanTLS(addr, TLSOptions{Timeout: time.Second})
	if rep.Reachable || len(fs) != 1 || fs[0].RuleID != "tls-unreachable" {
		t.Errorf("got %+v %+v", fs, rep)
	}
}

// --- live SSH probing against a fake server that sends KEXINIT ---

func fakeSSH(t *testing.T, banner string, kex, hostkeys string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprintf(c, "%s\r\n", banner)
		bufio.NewReader(c).ReadString('\n')
		var payload []byte
		payload = append(payload, 20)
		payload = append(payload, make([]byte, 16)...)
		for _, l := range []string{kex, hostkeys, "aes256-gcm@openssh.com", "aes256-gcm@openssh.com",
			"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
			payload = binary.BigEndian.AppendUint32(payload, uint32(len(l)))
			payload = append(payload, l...)
		}
		payload = append(payload, 0, 0, 0, 0, 0)
		pad := 8 - (len(payload)+5)%8
		if pad < 4 {
			pad += 8
		}
		pkt := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+pad+1))
		pkt = append(pkt, byte(pad))
		pkt = append(pkt, payload...)
		pkt = append(pkt, make([]byte, pad)...)
		c.Write(pkt)
		time.Sleep(200 * time.Millisecond)
	}()
	return ln.Addr().String()
}

func TestScanSSHLive(t *testing.T) {
	addr := fakeSSH(t, "SSH-2.0-OpenSSH_8.4p1", "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1", "rsa-sha2-512,ssh-rsa,ssh-ed25519")
	fs, rep := ScanSSH(addr, 2*time.Second)
	r := rules(fs)
	if f, ok := r["ssh-classical-key-exchange"]; !ok || f.Severity != Critical || !strings.Contains(f.Message, "OpenSSH 8.4") {
		t.Fatalf("want critical classical kex, got %+v", fs)
	}
	if _, ok := r["ssh-weak-key-exchange"]; !ok {
		t.Error("weak group14-sha1 not reported")
	}
	if len(rep.HostKeys) != 3 || rep.Banner != "SSH-2.0-OpenSSH_8.4p1" {
		t.Errorf("report: %+v", rep)
	}

	addr = fakeSSH(t, "SSH-2.0-OpenSSH_10.0", "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256", "ssh-ed25519")
	fs, rep = ScanSSH(addr, 2*time.Second)
	if f, ok := rules(fs)["ssh-pq-key-exchange"]; !ok || f.Quantum != Hybrid {
		t.Fatalf("want PQ kex, got %+v", fs)
	}
	if len(rep.PQKex) != 2 {
		t.Errorf("PQ kex: %v", rep.PQKex)
	}
}
