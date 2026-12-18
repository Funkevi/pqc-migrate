// Package pqhs is a small, crypto-agile, hybrid post-quantum secure channel.
//
// It exists to show the ideas behind TLS 1.3's X25519MLKEM768 in code that
// fits on a few screens:
//
//	Client                                             Server
//	ClientHello  {schemes, sig schemes, key share} -->
//	                                  <-- HelloRetryRequest {scheme}   (only if the key share's scheme isn't the server's choice)
//	ClientHello  {..., key share for that scheme}  -->
//	                     <-- ServerHello {ciphertext}
//	                     <-- ServerAuth  {sig scheme, public key, signature over transcript}
//	                     <-- ServerFinished {HMAC}
//	ClientFinished {HMAC}                          -->
//	[application data, AES-256-GCM]               <-->
//
// The KEM comes from the kem registry, so the same code runs X25519,
// ML-KEM-768, X25519MLKEM768 or any registered scheme. The server signs the
// whole transcript, including the client's offered list, so an attacker who
// strips post-quantum schemes from the ClientHello breaks the signature:
// downgrade protection.
package pqhs

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"sync"
	"time"

	"pqcmigrate/internal/kem"
)

const (
	protocolVersion = 1

	msgClientHello    = 1
	msgServerHello    = 2
	msgHelloRetry     = 3
	msgServerAuth     = 4
	msgServerFinished = 5
	msgClientFinished = 6
	msgAppData        = 0x17
	msgAlert          = 0x15

	maxHandshakeFrame = 1 << 20
	maxRecordPlain    = 16 << 10
)

var (
	ErrDowngrade   = errors.New("pqhs: server chose a classical scheme but the client requires quantum-safe key exchange")
	ErrNoCommon    = errors.New("pqhs: no common key-exchange scheme")
	ErrBadFinished = errors.New("pqhs: finished MAC mismatch")
)

// ClientConfig configures the client side.
type ClientConfig struct {
	// Schemes in preference order. The first gets a key share.
	Schemes []kem.Scheme
	// SignatureSchemes the client accepts for server authentication.
	SignatureSchemes []uint16
	// ServerKey is the pinned PKIX public key of the server. Required unless
	// InsecureSkipVerify is set.
	ServerKey          []byte
	InsecureSkipVerify bool
	// RequireQuantumSafe refuses sessions whose KEM is not PQ or hybrid.
	RequireQuantumSafe bool
}

// ServerConfig configures the server side.
type ServerConfig struct {
	// Schemes in server preference order.
	Schemes  []kem.Scheme
	Identity *Identity
}

// State describes a finished handshake.
type State struct {
	Scheme          kem.Scheme
	SignatureScheme uint16
	HelloRetry      bool
	// Handshake bytes on the wire, from this side's point of view.
	BytesSent, BytesReceived int
	// Flights counts direction changes seen by this side.
	Flights  int
	Duration time.Duration
}

// RoundTrips is the number of network round trips before the client can
// send application data (client view: hello, server flight, finished+data
// is 3 flights = 1 RTT; with a HelloRetryRequest it is 5 flights = 2 RTT).
func (s State) RoundTrips() int { return s.Flights / 2 }

// Conn is an established pqhs channel.
type Conn struct {
	raw   net.Conn
	br    *bufio.Reader
	state State

	wmu        sync.Mutex
	wAEAD      cipher.AEAD
	wIV        [12]byte
	wSeq       uint64
	rAEAD      cipher.AEAD
	rIV        [12]byte
	rSeq       uint64
	rBuf       []byte
	transcript hash.Hash

	lastDir byte // 's' or 'r', for counting flights
}

// State returns the handshake summary.
func (c *Conn) State() State { return c.state }

// --- framing ---

func (c *Conn) writeFrame(typ byte, body []byte) error {
	if len(body) >= 1<<24 {
		return errors.New("pqhs: frame too large")
	}
	hdr := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	if c.transcript != nil && typ != msgAppData {
		c.transcript.Write(hdr)
		c.transcript.Write(body)
	}
	if c.lastDir != 's' {
		c.state.Flights++
		c.lastDir = 's'
	}
	c.state.BytesSent += 4 + len(body)
	_, err := c.raw.Write(append(hdr, body...))
	return err
}

func (c *Conn) readFrame(limit int) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if n > limit {
		return 0, nil, fmt.Errorf("pqhs: frame of %d bytes exceeds limit", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c.br, body); err != nil {
		return 0, nil, err
	}
	if hdr[0] == msgAlert {
		return 0, nil, fmt.Errorf("pqhs: peer alert: %s", string(body))
	}
	if c.transcript != nil && hdr[0] != msgAppData {
		c.transcript.Write(hdr[:])
		c.transcript.Write(body)
	}
	if c.lastDir != 'r' {
		c.state.Flights++
		c.lastDir = 'r'
	}
	c.state.BytesReceived += 4 + n
	return hdr[0], body, nil
}

func (c *Conn) expect(want byte) ([]byte, error) {
	typ, body, err := c.readFrame(maxHandshakeFrame)
	if err != nil {
		return nil, err
	}
	if typ != want {
		return nil, fmt.Errorf("pqhs: expected message %d, got %d", want, typ)
	}
	return body, nil
}

// alert tells the peer why the handshake failed. It is best effort: the peer
// may itself be blocked writing, so it must not hang the failing side.
func (c *Conn) alert(msg string) {
	c.raw.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	c.writeFrame(msgAlert, []byte(msg))
	c.raw.SetWriteDeadline(time.Time{})
}

func (c *Conn) thash() []byte {
	return c.transcript.Sum(nil)
}

// --- encoding helpers ---

type builder struct{ b []byte }

func (w *builder) u8(v byte)    { w.b = append(w.b, v) }
func (w *builder) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *builder) raw(v []byte) { w.b = append(w.b, v...) }
func (w *builder) bytes32(v []byte) {
	w.b = binary.BigEndian.AppendUint32(w.b, uint32(len(v)))
	w.b = append(w.b, v...)
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) need(n int) bool {
	if r.err == nil && len(r.b) < n {
		r.err = errors.New("pqhs: truncated message")
	}
	return r.err == nil
}
func (r *reader) u8() byte {
	if !r.need(1) {
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}
func (r *reader) u16() uint16 {
	if !r.need(2) {
		return 0
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return v
}
func (r *reader) fixed(n int) []byte {
	if !r.need(n) {
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}
func (r *reader) bytes32() []byte {
	if !r.need(4) {
		return nil
	}
	n := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	if uint64(n) > uint64(len(r.b)) {
		r.err = errors.New("pqhs: truncated message")
		return nil
	}
	return r.fixed(int(n))
}

type clientHello struct {
	schemes []uint16
	sigs    []uint16
	shareID uint16
	share   []byte
}

func (h clientHello) marshal() []byte {
	var w builder
	w.u8(protocolVersion)
	rnd := make([]byte, 32)
	rand.Read(rnd)
	w.raw(rnd)
	w.u8(byte(len(h.schemes)))
	for _, s := range h.schemes {
		w.u16(s)
	}
	w.u8(byte(len(h.sigs)))
	for _, s := range h.sigs {
		w.u16(s)
	}
	w.u16(h.shareID)
	w.bytes32(h.share)
	return w.b
}

func parseClientHello(b []byte) (clientHello, error) {
	r := &reader{b: b}
	var h clientHello
	if v := r.u8(); r.err == nil && v != protocolVersion {
		return h, fmt.Errorf("pqhs: unsupported version %d", v)
	}
	r.fixed(32)
	for n := int(r.u8()); n > 0 && r.err == nil; n-- {
		h.schemes = append(h.schemes, r.u16())
	}
	for n := int(r.u8()); n > 0 && r.err == nil; n-- {
		h.sigs = append(h.sigs, r.u16())
	}
	h.shareID = r.u16()
	h.share = r.bytes32()
	return h, r.err
}

// --- key schedule ---

type keys struct {
	cFinished, sFinished []byte
	hs                   []byte
}

func deriveHandshake(ss, th []byte) keys {
	hs, _ := hkdf.Extract(sha256.New, ss, []byte("pqhs v1"))
	cf, _ := hkdf.Expand(sha256.New, hs, "c finished "+string(th), 32)
	sf, _ := hkdf.Expand(sha256.New, hs, "s finished "+string(th), 32)
	return keys{cFinished: cf, sFinished: sf, hs: hs}
}

func (c *Conn) installTraffic(hs, th []byte, isClient bool) error {
	mk := func(label string) (cipher.AEAD, [12]byte, error) {
		var iv [12]byte
		key, err := hkdf.Expand(sha256.New, hs, label+" key "+string(th), 32)
		if err != nil {
			return nil, iv, err
		}
		ivb, err := hkdf.Expand(sha256.New, hs, label+" iv "+string(th), 12)
		if err != nil {
			return nil, iv, err
		}
		copy(iv[:], ivb)
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, iv, err
		}
		a, err := cipher.NewGCM(blk)
		return a, iv, err
	}
	c2s, c2sIV, err := mk("c ap")
	if err != nil {
		return err
	}
	s2c, s2cIV, err := mk("s ap")
	if err != nil {
		return err
	}
	if isClient {
		c.wAEAD, c.wIV, c.rAEAD, c.rIV = c2s, c2sIV, s2c, s2cIV
	} else {
		c.wAEAD, c.wIV, c.rAEAD, c.rIV = s2c, s2cIV, c2s, c2sIV
	}
	return nil
}

func mac(key, th []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(th)
	return m.Sum(nil)
}

func ids(ss []kem.Scheme) []uint16 {
	out := make([]uint16, len(ss))
	for i, s := range ss {
		out[i] = s.ID()
	}
	return out
}

// --- client ---

// Client runs the client handshake over an existing connection.
func Client(raw net.Conn, cfg *ClientConfig) (*Conn, error) {
	start := time.Now()
	if len(cfg.Schemes) == 0 {
		return nil, errors.New("pqhs: client has no schemes")
	}
	if cfg.ServerKey == nil && !cfg.InsecureSkipVerify {
		return nil, errors.New("pqhs: no pinned server key (set ServerKey or InsecureSkipVerify)")
	}
	sigs := cfg.SignatureSchemes
	if len(sigs) == 0 {
		sigs = AllSignatureSchemes
	}
	c := &Conn{raw: raw, br: bufio.NewReader(raw), transcript: sha256.New()}

	share := cfg.Schemes[0]
	sk, err := share.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	hello := clientHello{schemes: ids(cfg.Schemes), sigs: sigs, shareID: share.ID(), share: sk.PublicKey()}
	if err := c.writeFrame(msgClientHello, hello.marshal()); err != nil {
		return nil, err
	}
	typ, body, err := c.readFrame(maxHandshakeFrame)
	if err != nil {
		return nil, err
	}
	if typ == msgHelloRetry {
		r := &reader{b: body}
		id := r.u16()
		if r.err != nil {
			return nil, r.err
		}
		var chosen kem.Scheme
		for _, s := range cfg.Schemes {
			if s.ID() == id && s != share {
				chosen = s
			}
		}
		if chosen == nil {
			c.alert("illegal retry")
			return nil, fmt.Errorf("pqhs: server asked for scheme 0x%04x the client did not offer", id)
		}
		c.state.HelloRetry = true
		share = chosen
		if sk, err = share.GenerateKeyPair(); err != nil {
			return nil, err
		}
		hello.shareID, hello.share = share.ID(), sk.PublicKey()
		if err := c.writeFrame(msgClientHello, hello.marshal()); err != nil {
			return nil, err
		}
		if typ, body, err = c.readFrame(maxHandshakeFrame); err != nil {
			return nil, err
		}
	}
	if typ != msgServerHello {
		return nil, fmt.Errorf("pqhs: expected ServerHello, got %d", typ)
	}
	r := &reader{b: body}
	r.fixed(32)
	id := r.u16()
	ct := r.bytes32()
	if r.err != nil {
		return nil, r.err
	}
	if id != share.ID() {
		c.alert("wrong scheme")
		return nil, errors.New("pqhs: ServerHello scheme does not match key share")
	}
	if cfg.RequireQuantumSafe && !share.QuantumSafe() {
		c.alert("quantum-safe required")
		return nil, ErrDowngrade
	}
	ss, err := sk.Decapsulate(ct)
	if err != nil {
		c.alert("decapsulation failed")
		return nil, err
	}
	thSH := c.thash()

	authBody, err := c.expect(msgServerAuth)
	if err != nil {
		return nil, err
	}
	ar := &reader{b: authBody}
	sigScheme := ar.u16()
	pub := ar.bytes32()
	sig := ar.bytes32()
	if ar.err != nil {
		return nil, ar.err
	}
	okSig := false
	for _, s := range sigs {
		okSig = okSig || s == sigScheme
	}
	if !okSig {
		c.alert("signature scheme not offered")
		return nil, fmt.Errorf("pqhs: server used %s, which the client did not offer", SignatureName(sigScheme))
	}
	if !cfg.InsecureSkipVerify && !bytes.Equal(pub, cfg.ServerKey) {
		c.alert("unknown server key")
		return nil, fmt.Errorf("pqhs: server key fingerprint %s does not match the pinned key", Fingerprint(pub)[:16])
	}
	if err := verify(sigScheme, pub, signedContent(thSH), sig); err != nil {
		c.alert("bad signature")
		return nil, err
	}
	thAuth := c.thash()
	k := deriveHandshake(ss, thSH)

	fin, err := c.expect(msgServerFinished)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(fin, mac(k.sFinished, thAuth)) {
		c.alert("bad finished")
		return nil, ErrBadFinished
	}
	thSF := c.thash()
	if err := c.writeFrame(msgClientFinished, mac(k.cFinished, thSF)); err != nil {
		return nil, err
	}
	if err := c.installTraffic(k.hs, c.thash(), true); err != nil {
		return nil, err
	}
	c.state.Scheme, c.state.SignatureScheme, c.state.Duration = share, sigScheme, time.Since(start)
	c.transcript = nil
	return c, nil
}

func signedContent(th []byte) []byte {
	return append([]byte("pqhs v1 server signature\x00"), th...)
}

// --- server ---

// Server runs the server handshake over an existing connection.
func Server(raw net.Conn, cfg *ServerConfig) (*Conn, error) {
	start := time.Now()
	if cfg.Identity == nil || len(cfg.Schemes) == 0 {
		return nil, errors.New("pqhs: server needs an identity and schemes")
	}
	c := &Conn{raw: raw, br: bufio.NewReader(raw), transcript: sha256.New()}
	body, err := c.expect(msgClientHello)
	if err != nil {
		return nil, err
	}
	hello, err := parseClientHello(body)
	if err != nil {
		c.alert("bad hello")
		return nil, err
	}
	offered := map[uint16]bool{}
	for _, s := range hello.schemes {
		offered[s] = true
	}
	var chosen kem.Scheme
	for _, s := range cfg.Schemes {
		if offered[s.ID()] {
			chosen = s
			break
		}
	}
	if chosen == nil {
		c.alert("no common scheme")
		return nil, ErrNoCommon
	}
	sigOK := false
	for _, s := range hello.sigs {
		sigOK = sigOK || s == cfg.Identity.Scheme
	}
	if !sigOK {
		c.alert("no common signature scheme")
		return nil, fmt.Errorf("pqhs: client does not accept %s", SignatureName(cfg.Identity.Scheme))
	}
	if hello.shareID != chosen.ID() {
		var w builder
		w.u16(chosen.ID())
		if err := c.writeFrame(msgHelloRetry, w.b); err != nil {
			return nil, err
		}
		c.state.HelloRetry = true
		if body, err = c.expect(msgClientHello); err != nil {
			return nil, err
		}
		if hello, err = parseClientHello(body); err != nil {
			return nil, err
		}
		if hello.shareID != chosen.ID() {
			c.alert("retry ignored")
			return nil, errors.New("pqhs: client ignored HelloRetryRequest")
		}
	}
	ct, ss, err := chosen.Encapsulate(hello.share)
	if err != nil {
		c.alert("bad key share")
		return nil, err
	}
	var w builder
	rnd := make([]byte, 32)
	rand.Read(rnd)
	w.raw(rnd)
	w.u16(chosen.ID())
	w.bytes32(ct)
	if err := c.writeFrame(msgServerHello, w.b); err != nil {
		return nil, err
	}
	thSH := c.thash()
	pub, err := cfg.Identity.PublicKeyDER()
	if err != nil {
		return nil, err
	}
	sig, err := cfg.Identity.sign(signedContent(thSH))
	if err != nil {
		return nil, err
	}
	var a builder
	a.u16(cfg.Identity.Scheme)
	a.bytes32(pub)
	a.bytes32(sig)
	if err := c.writeFrame(msgServerAuth, a.b); err != nil {
		return nil, err
	}
	k := deriveHandshake(ss, thSH)
	if err := c.writeFrame(msgServerFinished, mac(k.sFinished, c.thash())); err != nil {
		return nil, err
	}
	thSF := c.thash()
	fin, err := c.expect(msgClientFinished)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(fin, mac(k.cFinished, thSF)) {
		c.alert("bad finished")
		return nil, ErrBadFinished
	}
	if err := c.installTraffic(k.hs, c.thash(), false); err != nil {
		return nil, err
	}
	c.state.Scheme, c.state.SignatureScheme, c.state.Duration = chosen, cfg.Identity.Scheme, time.Since(start)
	c.transcript = nil
	return c, nil
}

// --- records ---

func nonce(iv [12]byte, seq uint64) []byte {
	n := iv
	for i := 0; i < 8; i++ {
		n[11-i] ^= byte(seq >> (8 * i))
	}
	return n[:]
}

// Write encrypts and sends application data.
func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := p[:min(len(p), maxRecordPlain)]
		n := len(chunk) + c.wAEAD.Overhead()
		hdr := []byte{msgAppData, byte(n >> 16), byte(n >> 8), byte(n)}
		sealed := c.wAEAD.Seal(hdr, nonce(c.wIV, c.wSeq), chunk, hdr)
		c.wSeq++
		if _, err := c.raw.Write(sealed); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

// Read receives and decrypts application data.
func (c *Conn) Read(p []byte) (int, error) {
	for len(c.rBuf) == 0 {
		var hdr [4]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return 0, err
		}
		n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
		if n > maxRecordPlain+c.rAEAD.Overhead() {
			return 0, errors.New("pqhs: record too large")
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(c.br, body); err != nil {
			return 0, err
		}
		if hdr[0] == msgAlert {
			return 0, io.EOF
		}
		if hdr[0] != msgAppData {
			return 0, fmt.Errorf("pqhs: unexpected message %d", hdr[0])
		}
		plain, err := c.rAEAD.Open(nil, nonce(c.rIV, c.rSeq), body, hdr[:])
		if err != nil {
			return 0, errors.New("pqhs: record authentication failed")
		}
		c.rSeq++
		c.rBuf = plain
	}
	n := copy(p, c.rBuf)
	c.rBuf = c.rBuf[n:]
	return n, nil
}

// Close closes the underlying connection.
func (c *Conn) Close() error { return c.raw.Close() }
