package pqhs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"pqcmigrate/internal/kem"
)

type result struct {
	c   *Conn
	err error
}

func handshake(t *testing.T, ccfg *ClientConfig, scfg *ServerConfig) (*Conn, *Conn, error, error) {
	t.Helper()
	a, b := net.Pipe()
	ch := make(chan result, 1)
	go func() {
		c, err := Server(b, scfg)
		if err != nil {
			b.Close()
		}
		ch <- result{c, err}
	}()
	cc, cerr := Client(a, ccfg)
	if cerr != nil {
		a.Close()
	}
	sr := <-ch
	return cc, sr.c, cerr, sr.err
}

func identity(t *testing.T, s uint16) (*Identity, []byte) {
	id, err := GenerateIdentity(s)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := id.PublicKeyDER()
	return id, pub
}

func TestHandshakeEverySchemeAndSignature(t *testing.T) {
	for _, sig := range []uint16{SigEd25519, SigECDSAP256, SigMLDSA44, SigMLDSA65, SigMLDSA87} {
		id, pub := identity(t, sig)
		for _, s := range kem.All() {
			t.Run(SignatureName(sig)+"/"+s.Name(), func(t *testing.T) {
				cc, sc, cerr, serr := handshake(t,
					&ClientConfig{Schemes: []kem.Scheme{s}, ServerKey: pub},
					&ServerConfig{Schemes: []kem.Scheme{s}, Identity: id})
				if cerr != nil || serr != nil {
					t.Fatalf("client=%v server=%v", cerr, serr)
				}
				if cc.State().Scheme != s || cc.State().SignatureScheme != sig || cc.State().RoundTrips() != 1 {
					t.Errorf("state %+v", cc.State())
				}
				msg := bytes.Repeat([]byte("post-quantum "), 3000) // > one record
				go func() { cc.Write(msg); cc.Close() }()
				got, _ := io.ReadAll(sc)
				if !bytes.Equal(got, msg) {
					t.Fatalf("echo mismatch: %d vs %d bytes", len(got), len(msg))
				}
			})
		}
	}
}

func TestHelloRetryNegotiation(t *testing.T) {
	id, pub := identity(t, SigMLDSA65)
	// Client leads with X25519; server insists on the hybrid.
	cc, _, cerr, serr := handshake(t,
		&ClientConfig{Schemes: []kem.Scheme{kem.X25519, kem.X25519MLKEM768}, ServerKey: pub},
		&ServerConfig{Schemes: []kem.Scheme{kem.X25519MLKEM768, kem.X25519}, Identity: id})
	if cerr != nil || serr != nil {
		t.Fatalf("client=%v server=%v", cerr, serr)
	}
	st := cc.State()
	if !st.HelloRetry || st.Scheme != kem.X25519MLKEM768 || st.RoundTrips() != 2 {
		t.Errorf("want HRR to X25519MLKEM768 in 2 RTT, got %+v (rtt=%d)", st, st.RoundTrips())
	}
}

func TestNoCommonScheme(t *testing.T) {
	id, pub := identity(t, SigEd25519)
	_, _, cerr, serr := handshake(t,
		&ClientConfig{Schemes: []kem.Scheme{kem.P256}, ServerKey: pub},
		&ServerConfig{Schemes: []kem.Scheme{kem.MLKEM768}, Identity: id})
	if !errors.Is(serr, ErrNoCommon) || cerr == nil {
		t.Errorf("client=%v server=%v", cerr, serr)
	}
}

func TestPinnedKeyMismatch(t *testing.T) {
	id, _ := identity(t, SigMLDSA65)
	_, other := identity(t, SigMLDSA65)
	_, _, cerr, _ := handshake(t,
		&ClientConfig{Schemes: []kem.Scheme{kem.X25519MLKEM768}, ServerKey: other},
		&ServerConfig{Schemes: []kem.Scheme{kem.X25519MLKEM768}, Identity: id})
	if cerr == nil || !strings.Contains(cerr.Error(), "does not match the pinned key") {
		t.Errorf("want pin failure, got %v", cerr)
	}
}

func TestRequireQuantumSafe(t *testing.T) {
	id, pub := identity(t, SigEd25519)
	_, _, cerr, _ := handshake(t,
		&ClientConfig{Schemes: []kem.Scheme{kem.X25519}, ServerKey: pub, RequireQuantumSafe: true},
		&ServerConfig{Schemes: []kem.Scheme{kem.X25519}, Identity: id})
	if !errors.Is(cerr, ErrDowngrade) {
		t.Errorf("want ErrDowngrade, got %v", cerr)
	}
}

// An active attacker rewrites the ClientHello so it only offers X25519.
// The server then retries to X25519, but its signature covers the tampered
// transcript, so the client must refuse.
func TestDowngradeAttackDetected(t *testing.T) {
	id, pub := identity(t, SigMLDSA65)
	clientSide, proxyC := net.Pipe()
	proxyS, serverSide := net.Pipe()
	go func() {
		var hdr [4]byte
		io.ReadFull(proxyC, hdr[:])
		n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
		body := make([]byte, n)
		io.ReadFull(proxyC, body)
		// body: ver(1) random(32) n(1) ids(2n) ...
		cnt := int(body[33])
		rest := body[34+2*cnt:]
		forged := append([]byte{}, body[:33]...)
		forged = append(forged, 1)
		forged = binary.BigEndian.AppendUint16(forged, kem.X25519.ID())
		forged = append(forged, rest...)
		m := len(forged)
		proxyS.Write(append([]byte{hdr[0], byte(m >> 16), byte(m >> 8), byte(m)}, forged...))
		go io.Copy(proxyS, proxyC)
		io.Copy(proxyC, proxyS)
	}()
	go Server(serverSide, &ServerConfig{Schemes: []kem.Scheme{kem.X25519MLKEM768, kem.X25519}, Identity: id})
	_, err := Client(clientSide, &ClientConfig{Schemes: []kem.Scheme{kem.X25519MLKEM768, kem.X25519}, ServerKey: pub})
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("downgrade not detected: %v", err)
	}
}

func TestTamperedRecordRejected(t *testing.T) {
	id, pub := identity(t, SigEd25519)
	clientSide, proxyC := net.Pipe()
	proxyS, serverSide := net.Pipe()
	flip := make(chan bool, 1)
	go io.Copy(proxyC, proxyS) // server -> client untouched
	go func() {                // client -> server: flip a bit once handshake is over
		buf := make([]byte, 64<<10)
		for {
			n, err := proxyC.Read(buf)
			if err != nil {
				proxyS.Close()
				return
			}
			select {
			case <-flip:
				buf[n-1] ^= 1
			default:
			}
			proxyS.Write(buf[:n])
		}
	}()
	sch := make(chan result, 1)
	go func() {
		c, err := Server(serverSide, &ServerConfig{Schemes: []kem.Scheme{kem.X25519MLKEM768}, Identity: id})
		sch <- result{c, err}
	}()
	cc, err := Client(clientSide, &ClientConfig{Schemes: []kem.Scheme{kem.X25519MLKEM768}, ServerKey: pub})
	if err != nil {
		t.Fatal(err)
	}
	sr := <-sch
	if sr.err != nil {
		t.Fatal(sr.err)
	}
	flip <- true
	go cc.Write([]byte("hello"))
	buf := make([]byte, 16)
	if _, err := sr.c.Read(buf); err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("tampered record accepted: %v", err)
	}
}

func TestIdentityRoundTripFiles(t *testing.T) {
	dir := t.TempDir()
	for _, s := range []uint16{SigEd25519, SigECDSAP256, SigMLDSA65} {
		id, pub := identity(t, s)
		if err := SaveIdentity(id, dir+"/k.pem", dir+"/k.pub"); err != nil {
			t.Fatal(err)
		}
		back, err := LoadIdentity(dir + "/k.pem")
		if err != nil || back.Scheme != s {
			t.Fatalf("%s: %v %+v", SignatureName(s), err, back)
		}
		p, _ := LoadPublicKey(dir + "/k.pub")
		if !bytes.Equal(p, pub) {
			t.Fatalf("%s: public key mismatch", SignatureName(s))
		}
	}
}
