package scan

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// TLSReport is what a TLS probe learned about one endpoint.
type TLSReport struct {
	Target         string          `json:"target"`
	Reachable      bool            `json:"reachable"`
	Error          string          `json:"error,omitempty"`
	Version        string          `json:"version,omitempty"`
	CipherSuite    string          `json:"cipher_suite,omitempty"`
	NegotiatedKEX  string          `json:"negotiated_group,omitempty"`
	PQGroups       map[string]bool `json:"pq_groups"`
	AcceptsTLS12   bool            `json:"accepts_tls12"`
	TLS12Group     string          `json:"tls12_group,omitempty"`
	RSAKeyExchange bool            `json:"rsa_key_exchange"`
	ChainVerified  bool            `json:"chain_verified"`
	VerifyError    string          `json:"verify_error,omitempty"`
	Chain          []string        `json:"chain,omitempty"`
}

// TLSOptions configures a TLS probe.
type TLSOptions struct {
	Timeout    time.Duration
	ServerName string // SNI; defaults to the host part of the target
	// RootCAs replaces the system roots for chain verification (tests).
	RootCAs *x509.CertPool
}

var pqGroupsToProbe = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}

func isPQGroup(c tls.CurveID) bool {
	for _, g := range pqGroupsToProbe {
		if g == c {
			return true
		}
	}
	return false
}

func groupAlgorithm(c tls.CurveID) string {
	switch c {
	case tls.X25519:
		return "X25519"
	case tls.CurveP256, tls.CurveP384, tls.CurveP521:
		return "ECDH"
	case tls.MLKEM1024:
		return "ML-KEM"
	case 0:
		return "DH"
	}
	if isPQGroup(c) {
		return "Hybrid KEM"
	}
	return c.String()
}

// ScanTLS probes one host:port.
func ScanTLS(target string, opt TLSOptions) ([]Finding, TLSReport) {
	if opt.Timeout == 0 {
		opt.Timeout = 8 * time.Second
	}
	if !strings.Contains(target, ":") || strings.HasSuffix(target, "]") {
		target += ":443"
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return nil, TLSReport{Target: target, Error: err.Error()}
	}
	sni := opt.ServerName
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}
	rep := TLSReport{Target: target, PQGroups: map[string]bool{}}

	probe := func(cfg *tls.Config) (*tls.ConnectionState, error) {
		cfg.ServerName = sni
		cfg.InsecureSkipVerify = true // the chain is verified separately below
		d := &net.Dialer{Timeout: opt.Timeout}
		conn, err := tls.DialWithDialer(d, "tcp", target, cfg)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		st := conn.ConnectionState()
		return &st, nil
	}

	// 1. What does the server pick when offered everything, PQ first?
	main, err := probe(&tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
	})
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) || strings.Contains(err.Error(), "connect") {
			rep.Error = err.Error()
			return []Finding{{RuleID: "tls-unreachable", Source: SourceTLS, Target: target,
				Quantum: Unknown, Severity: Info, Usage: Protocol,
				Message: "Could not complete a TLS handshake: " + err.Error()}}, rep
		}
	}
	if main != nil {
		rep.Reachable = true
		rep.Version = tls.VersionName(main.Version)
		rep.CipherSuite = tls.CipherSuiteName(main.CipherSuite)
		rep.NegotiatedKEX = main.CurveID.String()
		if isPQGroup(main.CurveID) {
			rep.PQGroups[main.CurveID.String()] = true
		}
	}

	// 2. Which post-quantum groups does it accept on their own?
	for _, g := range pqGroupsToProbe {
		if rep.PQGroups[g.String()] {
			continue
		}
		if st, err := probe(&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{g}}); err == nil {
			rep.Reachable = true
			rep.PQGroups[st.CurveID.String()] = true
			if main == nil {
				main = st
			}
		}
	}

	// 3. Does it still take TLS 1.2 (which has no hybrid groups)?
	if st, err := probe(&tls.Config{MaxVersion: tls.VersionTLS12}); err == nil {
		rep.Reachable = true
		rep.AcceptsTLS12 = true
		rep.TLS12Group = st.CurveID.String()
		if main == nil {
			main = st
		}
	}

	// 4. Static RSA key transport (no forward secrecy).
	if st, err := probe(&tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA}}); err == nil &&
		strings.HasPrefix(tls.CipherSuiteName(st.CipherSuite), "TLS_RSA_WITH_") {
		rep.RSAKeyExchange = true // confirmed by the negotiated suite, not assumed
	}

	if main == nil {
		rep.Error = "no TLS handshake succeeded"
		return []Finding{{RuleID: "tls-unreachable", Source: SourceTLS, Target: target,
			Quantum: Unknown, Severity: Info, Usage: Protocol, Message: "No TLS handshake succeeded with any probe"}}, rep
	}
	if rep.Version == "" {
		rep.Version = tls.VersionName(main.Version)
		rep.CipherSuite = tls.CipherSuiteName(main.CipherSuite)
		rep.NegotiatedKEX = main.CurveID.String()
	}

	var out []Finding
	base := func(f Finding) Finding {
		f.Source, f.Target = SourceTLS, target
		if f.Details == nil {
			f.Details = map[string]string{}
		}
		f.Details["version"] = rep.Version
		f.Details["cipher_suite"] = rep.CipherSuite
		return f
	}

	var pqList []string
	for _, g := range pqGroupsToProbe {
		if rep.PQGroups[g.String()] {
			pqList = append(pqList, g.String())
		}
	}
	if len(pqList) == 0 {
		out = append(out, base(Finding{RuleID: "tls-classical-key-exchange",
			Algorithm: groupAlgorithm(main.CurveID), Usage: KeyExchange, Severity: Critical,
			Message: fmt.Sprintf("Server only negotiates classical key exchange (%s). Traffic recorded today can be decrypted once a quantum computer exists", main.CurveID),
			Details: map[string]string{"negotiated_group": main.CurveID.String()}}))
	} else {
		f := base(Finding{RuleID: "tls-pq-key-exchange", Algorithm: "Hybrid KEM", Usage: KeyExchange,
			Message: "Server supports post-quantum key exchange: " + strings.Join(pqList, ", "),
			Details: map[string]string{"pq_groups": strings.Join(pqList, ","), "negotiated_group": rep.NegotiatedKEX}})
		if pqList[0] == "MLKEM1024" && len(pqList) == 1 {
			f.Algorithm = "ML-KEM"
		}
		out = append(out, f)
		if !isPQGroup(main.CurveID) {
			out = append(out, base(Finding{RuleID: "tls-prefers-classical", Algorithm: groupAlgorithm(main.CurveID),
				Usage: KeyExchange, Severity: Medium, fixedSeverity: true,
				Message: fmt.Sprintf("Server supports %s but chose %s when offered both; clients get classical key exchange", strings.Join(pqList, ", "), main.CurveID)}))
		}
	}
	if rep.AcceptsTLS12 {
		out = append(out, base(Finding{RuleID: "tls-accepts-tls12", Algorithm: groupAlgorithm(tls.CurveID(0)),
			Usage: Protocol, Severity: Medium, fixedSeverity: true,
			Message:     "Server accepts TLS 1.2, which has no hybrid post-quantum groups; downgraded or old clients get classical key exchange (" + rep.TLS12Group + ")",
			Remediation: "Require TLS 1.3 once client telemetry allows it.",
			Details:     map[string]string{"tls12_group": rep.TLS12Group}}))
		if rep.TLS12Group != "" {
			out[len(out)-1].Algorithm = groupAlgorithm(curveByName(rep.TLS12Group))
		}
	}
	if rep.RSAKeyExchange {
		out = append(out, base(Finding{RuleID: "tls-rsa-key-exchange", Algorithm: "RSA", Usage: KeyExchange,
			Severity:    Critical,
			Message:     "Server accepts static RSA key transport (TLS_RSA_*): no forward secrecy, so breaking one RSA key decrypts every recorded session",
			Remediation: "Disable TLS_RSA_* cipher suites."}))
	}

	// Certificate chain.
	certs := main.PeerCertificates
	for i, c := range certs {
		f := certFinding(target, 0, c)
		f.Source = SourceTLS
		f.RuleID = "tls-certificate"
		pos := "leaf"
		if i > 0 {
			pos = fmt.Sprintf("chain[%d]", i)
		}
		f.Details["position"] = pos
		f.Message = pos + ": " + f.Message
		rep.Chain = append(rep.Chain, fmt.Sprintf("%s (%s)", c.Subject.CommonName, keyLabel(describePublicKey(c.PublicKey).alg, describePublicKey(c.PublicKey).bits)))
		out = append(out, f)
	}
	if len(certs) > 0 {
		inter := x509.NewCertPool()
		for _, c := range certs[1:] {
			inter.AddCert(c)
		}
		_, err := certs[0].Verify(x509.VerifyOptions{DNSName: sni, Intermediates: inter, Roots: opt.RootCAs})
		rep.ChainVerified = err == nil
		if err != nil {
			rep.VerifyError = err.Error()
		}
	}
	for i := range out {
		Assess(&out[i])
	}
	return out, rep
}

func curveByName(name string) tls.CurveID {
	for _, c := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521} {
		if c.String() == name {
			return c
		}
	}
	return 0
}
