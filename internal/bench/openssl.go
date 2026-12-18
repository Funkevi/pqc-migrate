package bench

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// InteropResult records one cross-implementation handshake.
type InteropResult struct {
	Direction string `json:"direction"`
	Group     string `json:"group"`
	OK        bool   `json:"ok"`
	Detail    string `json:"detail"`
}

// OpenSSLVersion returns `openssl version`, or "" if it is not installed.
func OpenSSLVersion() string {
	out, err := exec.Command("openssl", "version").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func freePort() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	return l.Addr().String(), nil
}

// OpenSSLInterop checks X25519MLKEM768 both ways between Go's crypto/tls
// and the openssl CLI (OpenSSL 3.5+ has ML-KEM natively; older versions
// need the oqs-provider).
func OpenSSLInterop(workdir string) ([]InteropResult, error) {
	if OpenSSLVersion() == "" {
		return nil, fmt.Errorf("openssl not found in PATH")
	}
	chain, err := MakeChain(CertECDSA)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(workdir, 0o755); err != nil {
		return nil, err
	}
	certPath, chainPath, keyPath := filepath.Join(workdir, "cert.pem"), filepath.Join(workdir, "chain.pem"), filepath.Join(workdir, "key.pem")
	// s_server -cert reads only the first certificate; the intermediate goes in -cert_chain.
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.TLS.Certificate[0]})
	inter := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.TLS.Certificate[1]})
	kder, err := x509.MarshalPKCS8PrivateKey(chain.TLS.PrivateKey)
	if err != nil {
		return nil, err
	}
	os.WriteFile(certPath, leaf, 0o644)
	os.WriteFile(chainPath, inter, 0o644)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600)

	var out []InteropResult
	for _, g := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768} {
		out = append(out, goClientToOpenSSL(g, certPath, chainPath, keyPath, chain.Roots))
		out = append(out, openSSLClientToGo(g, chain))
	}
	return out, nil
}

func goClientToOpenSSL(g tls.CurveID, cert, chainFile, key string, roots *x509.CertPool) InteropResult {
	r := InteropResult{Direction: "Go client → openssl s_server", Group: g.String()}
	addr, err := freePort()
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	_, port, _ := net.SplitHostPort(addr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, "openssl", "s_server", "-accept", "127.0.0.1:"+port, "-cert", cert, "-cert_chain", chainFile, "-key", key,
		"-tls1_3", "-groups", g.String(), "-www", "-quiet", "-naccept", "1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	// s_server exits on stdin EOF, so keep stdin open until we are done.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	defer stdin.Close()
	if err := cmd.Start(); err != nil {
		r.Detail = err.Error()
		return r
	}
	defer cmd.Wait()
	var conn *tls.Conn
	for i := 0; i < 50; i++ {
		conn, err = tls.Dial("tcp", addr, &tls.Config{ServerName: "bench.local", RootCAs: roots, CurvePreferences: []tls.CurveID{g}})
		if err == nil || !strings.Contains(err.Error(), "refused") {
			break // connected, or a real TLS error worth reporting
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		cancel()
		cmd.Wait()
		r.Detail = err.Error() + " | openssl: " + strings.TrimSpace(stderr.String())
		return r
	}
	st := conn.ConnectionState()
	conn.Close()
	r.OK = st.CurveID == g
	r.Detail = fmt.Sprintf("negotiated %s, %s", st.CurveID, tls.CipherSuiteName(st.CipherSuite))
	return r
}

var negotiatedRE = regexp.MustCompile(`(?i)Negotiated TLS1\.3 group:\s*(\S+)|Server Temp Key:\s*([^\r\n]+)`)

func openSSLClientToGo(g tls.CurveID, chain *Chain) InteropResult {
	r := InteropResult{Direction: "openssl s_client → Go server", Group: g.String()}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{chain.TLS},
		CurvePreferences: []tls.CurveID{g}, MinVersion: tls.VersionTLS13})
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	defer ln.Close()
	got := make(chan tls.CurveID, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		tc := c.(*tls.Conn)
		if tc.Handshake() == nil {
			got <- tc.ConnectionState().CurveID
		}
		time.Sleep(200 * time.Millisecond)
		c.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "openssl", "s_client", "-connect", ln.Addr().String(), "-servername", "bench.local",
		"-tls1_3", "-groups", g.String(), "-brief")
	cmd.Stdin = strings.NewReader("Q\n")
	outb, _ := cmd.CombinedOutput()
	select {
	case c := <-got:
		r.OK = c == g
		r.Detail = "Go server negotiated " + c.String()
	case <-time.After(2 * time.Second):
		r.Detail = "no handshake"
	}
	if m := negotiatedRE.FindStringSubmatch(string(outb)); m != nil {
		v := m[1]
		if v == "" {
			v = m[2]
		}
		r.Detail += "; openssl reports " + strings.TrimSpace(v)
	}
	return r
}
