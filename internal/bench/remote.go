package bench

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

// RemoteResult compares classical and hybrid key exchange against one real
// public TLS server. Groups are measured interleaved (X25519, hybrid,
// X25519, hybrid, ...) so both see the same network conditions.
type RemoteResult struct {
	Host      string   `json:"host"`
	Supported bool     `json:"hybrid_supported"`
	Error     string   `json:"error,omitempty"`
	Classical Result   `json:"classical"`
	Hybrid    Result   `json:"hybrid"`
	TCPms     float64  `json:"tcp_connect_p50_ms"` // network RTT proxy
	Chain     []string `json:"chain,omitempty"`
}

// RunRemote performs n full handshakes per group against host:port with
// certificate verification against the system roots and no resumption.
func RunRemote(host string, n int) RemoteResult {
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	sni, _, _ := net.SplitHostPort(host)
	rr := RemoteResult{Host: host}
	groups := []tls.CurveID{tls.X25519, tls.X25519MLKEM768}
	times := map[tls.CurveID][]time.Duration{}
	var tcp []time.Duration
	res := map[tls.CurveID]*Result{
		tls.X25519:         {Protocol: "tls1.3", Name: "X25519", KEX: "X25519", Category: Classical, Profile: "internet:" + sni},
		tls.X25519MLKEM768: {Protocol: "tls1.3", Name: "X25519MLKEM768", KEX: "X25519MLKEM768", Category: HybridKEX, Profile: "internet:" + sni},
	}
	for i := 0; i < n; i++ {
		for _, g := range groups {
			t0 := time.Now()
			raw, err := net.DialTimeout("tcp", host, 10*time.Second)
			if err != nil {
				rr.Error = err.Error()
				return rr
			}
			tcp = append(tcp, time.Since(t0))
			cc := &countingConn{Conn: raw}
			tc := tls.Client(cc, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{g}})
			raw.SetDeadline(time.Now().Add(15 * time.Second))
			start := time.Now()
			err = tc.Handshake()
			el := time.Since(start)
			raw.Close()
			if err != nil {
				if g == tls.X25519MLKEM768 {
					rr.Error = "hybrid group refused: " + err.Error()
					groups = groups[:1]
					continue
				}
				rr.Error = err.Error()
				return rr
			}
			st := tc.ConnectionState()
			if st.CurveID != g {
				rr.Error = fmt.Sprintf("asked for %s, got %s", g, st.CurveID)
				return rr
			}
			times[g] = append(times[g], el)
			r := res[g]
			if r.TotalBytes == 0 {
				r.ClientSent, r.ServerSent, r.TotalBytes = cc.sent, cc.recv, cc.sent+cc.recv
				if len(cc.flights) > 0 {
					r.ClientHelloBytes = cc.flights[0].Bytes
				}
				if len(cc.flights) > 1 {
					r.ServerFlightBytes = cc.flights[1].Bytes
				}
				r.RoundTrips = len(cc.flights) / 2
				r.ClientHelloSegs, r.ServerFlightSegs = segs(r.ClientHelloBytes), segs(r.ServerFlightBytes)
				if len(rr.Chain) == 0 {
					for _, c := range st.PeerCertificates {
						rr.Chain = append(rr.Chain, c.Subject.CommonName+" ("+c.PublicKeyAlgorithm.String()+")")
					}
				}
			}
		}
	}
	if len(times[tls.X25519]) > 0 {
		stats(res[tls.X25519], times[tls.X25519])
		rr.Classical = *res[tls.X25519]
	}
	if len(times[tls.X25519MLKEM768]) > 0 {
		stats(res[tls.X25519MLKEM768], times[tls.X25519MLKEM768])
		rr.Hybrid = *res[tls.X25519MLKEM768]
		rr.Supported = true
	}
	if len(tcp) > 0 {
		var tr Result
		stats(&tr, tcp)
		rr.TCPms = tr.P50Ms
	}
	return rr
}
