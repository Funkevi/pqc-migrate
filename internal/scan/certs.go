package scan

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // needed to recognise legacy DSA keys
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// NISTDeprecation is when NIST IR 8547 deprecates 112-bit quantum-vulnerable
// public-key algorithms (they are disallowed entirely after 2035).
var NISTDeprecation = time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)

var sshKeyRE = regexp.MustCompile(`(ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519|ssh-ed448|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+(AAAA[0-9A-Za-z+/]+=*)`)

func looksLikeKeyMaterial(data []byte) bool {
	return bytes.Contains(data, []byte("-----BEGIN ")) || sshKeyRE.Match(data)
}

var oidNames = map[string]string{
	"1.2.840.113549.1.1.1":       "RSA",
	"1.2.840.113549.1.1.10":      "RSA", // RSASSA-PSS key
	"1.2.840.10045.2.1":          "EC",
	"1.3.101.110":                "X25519",
	"1.3.101.111":                "X448",
	"1.3.101.112":                "Ed25519",
	"1.3.101.113":                "Ed448",
	"1.2.840.10040.4.1":          "DSA",
	"1.2.840.113549.1.3.1":       "DH",
	"1.2.840.10046.2.1":          "DH",
	"2.16.840.1.101.3.4.3.17":    "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18":    "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19":    "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1":     "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":     "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":     "ML-KEM-1024",
	"1.2.840.113549.1.9.16.3.17": "LMS", // HSS/LMS (RFC 8708)
}

func oidAlgorithm(oid asn1.ObjectIdentifier) string {
	s := oid.String()
	if n, ok := oidNames[s]; ok {
		return n
	}
	// SLH-DSA parameter sets: 2.16.840.1.101.3.4.3.20 .. .31
	if strings.HasPrefix(s, "2.16.840.1.101.3.4.3.") {
		var n int
		fmt.Sscanf(strings.TrimPrefix(s, "2.16.840.1.101.3.4.3."), "%d", &n)
		if n >= 20 && n <= 35 {
			return "SLH-DSA"
		}
	}
	return "OID " + s
}

type keyDesc struct {
	alg   string
	bits  int
	curve string
}

func describePublicKey(pub any) keyDesc {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return keyDesc{"RSA", k.N.BitLen(), ""}
	case *ecdsa.PublicKey:
		return keyDesc{"ECDSA", k.Curve.Params().BitSize, k.Curve.Params().Name}
	case ed25519.PublicKey:
		return keyDesc{"Ed25519", 256, ""}
	case *ecdh.PublicKey:
		if k.Curve() == ecdh.X25519() {
			return keyDesc{"X25519", 256, ""}
		}
		return keyDesc{"ECDH", 0, fmt.Sprint(k.Curve())}
	case *dsa.PublicKey:
		return keyDesc{"DSA", k.P.BitLen(), ""}
	case *mldsa.PublicKey:
		return keyDesc{"ML-DSA", 0, k.Parameters().String()}
	}
	return keyDesc{"", 0, ""}
}

func describePrivateKey(priv any) keyDesc {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return describePublicKey(&k.PublicKey)
	case *ecdsa.PrivateKey:
		return describePublicKey(&k.PublicKey)
	case ed25519.PrivateKey:
		return keyDesc{"Ed25519", 256, ""}
	case *ecdh.PrivateKey:
		return describePublicKey(k.PublicKey())
	case *mldsa.PrivateKey:
		return describePublicKey(k.PublicKey())
	}
	return keyDesc{"", 0, ""}
}

// rawSPKIAlgorithm digs the algorithm OID out of a SubjectPublicKeyInfo.
func rawSPKIAlgorithm(der []byte) (string, bool) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return "", false
	}
	return oidAlgorithm(spki.Algorithm.Algorithm), true
}

// rawCertAlgorithms reads key and signature OIDs from a certificate Go
// can't fully parse (e.g. a composite or SLH-DSA certificate).
func rawCertAlgorithms(der []byte) (key, sig string, ok bool) {
	var cert struct {
		TBS struct {
			Version   int `asn1:"optional,explicit,default:0,tag:0"`
			Serial    asn1.RawValue
			SigAlg    pkix.AlgorithmIdentifier
			Issuer    asn1.RawValue
			Validity  asn1.RawValue
			Subject   asn1.RawValue
			PublicKey asn1.RawValue
		}
	}
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		return "", "", false
	}
	key, ok = rawSPKIAlgorithm(cert.TBS.PublicKey.FullBytes)
	return key, oidAlgorithm(cert.TBS.SigAlg.Algorithm), ok
}

func rawPKCS8Algorithm(der []byte) (string, bool) {
	var p8 struct {
		Version int
		Algo    pkix.AlgorithmIdentifier
		Key     []byte
	}
	if _, err := asn1.Unmarshal(der, &p8); err != nil {
		return "", false
	}
	return oidAlgorithm(p8.Algo.Algorithm), true
}

// ScanKeyMaterial reports certificates, public keys and private keys found
// in PEM text, DER files and OpenSSH key lines.
func ScanKeyMaterial(rel string, data []byte) []Finding {
	var out []Finding
	li := newLineIndex(data)

	if !bytes.Contains(data, []byte("-----BEGIN ")) && !sshKeyRE.Match(data) {
		// Binary DER file.
		if f, ok := derFinding(rel, data); ok {
			out = append(out, f)
		}
		return out
	}

	rest := data
	offset := 0
	for {
		idx := bytes.Index(rest, []byte("-----BEGIN "))
		if idx < 0 {
			break
		}
		block, after := pem.Decode(rest[idx:])
		if block == nil {
			// malformed block: skip past this marker
			rest = rest[idx+11:]
			offset += idx + 11
			continue
		}
		line := li.line(offset + idx)
		if f, ok := pemFinding(rel, line, block); ok {
			out = append(out, f)
		}
		consumed := len(rest) - len(after)
		offset += consumed
		rest = after
	}

	for _, m := range sshKeyRE.FindAllSubmatchIndex(data, -1) {
		line := li.line(m[0])
		typ := string(data[m[2]:m[3]])
		blob, err := base64.StdEncoding.DecodeString(string(data[m[4]:m[5]]))
		if err != nil {
			continue
		}
		f := sshPublicKeyFinding(typ, blob)
		f.Target, f.Line = rel, line
		f.RuleID = "ssh-public-key"
		f.Source = SourceKey
		if strings.Contains(strings.ToLower(rel), "known_hosts") {
			f.Message = "SSH host key (known_hosts) uses " + f.Algorithm
		}
		out = append(out, f)
	}
	return out
}

func sshPublicKeyFinding(typ string, blob []byte) Finding {
	f := Finding{Algorithm: typ, Usage: Signature, Message: "OpenSSH public key of type " + typ,
		Details: map[string]string{"ssh_key_type": typ}}
	if typ == "ssh-rsa" {
		// string "ssh-rsa", mpint e, mpint n
		parts := sshStrings(blob, 3)
		if len(parts) == 3 {
			f.KeySize = new(big.Int).SetBytes(parts[2]).BitLen()
		}
	}
	return f
}

// sshStrings reads up to n length-prefixed SSH wire strings.
func sshStrings(b []byte, n int) [][]byte {
	var out [][]byte
	for len(out) < n && len(b) >= 4 {
		l := binary.BigEndian.Uint32(b)
		if uint64(l) > uint64(len(b)-4) {
			break
		}
		out = append(out, b[4:4+l])
		b = b[4+l:]
	}
	return out
}

func certFinding(rel string, line int, cert *x509.Certificate) Finding {
	kd := describePublicKey(cert.PublicKey)
	alg := kd.alg
	if alg == "" {
		alg, _ = rawSPKIAlgorithm(cert.RawSubjectPublicKeyInfo)
	}
	f := Finding{RuleID: "certificate-public-key", Source: SourceCert, Target: rel, Line: line,
		Algorithm: alg, KeySize: kd.bits, Usage: Certificate,
		Details: map[string]string{
			"subject":             cert.Subject.String(),
			"issuer":              cert.Issuer.String(),
			"not_after":           cert.NotAfter.UTC().Format(time.DateOnly),
			"signature_algorithm": cert.SignatureAlgorithm.String(),
			"is_ca":               fmt.Sprint(cert.IsCA),
		}}
	if kd.curve != "" {
		f.Details["curve"] = kd.curve
	}
	what := "Certificate"
	if cert.IsCA {
		what = "CA certificate"
	}
	f.Message = fmt.Sprintf("%s %q has a %s key", what, cert.Subject.CommonName, keyLabel(alg, kd.bits))
	if time.Now().After(cert.NotAfter) {
		f.Details["expired"] = "true"
	}
	if QuantumStatus(CanonicalAlgorithm(alg)) == Vulnerable && cert.NotAfter.After(NISTDeprecation) {
		f.Severity = High
		f.Message += fmt.Sprintf(" and is valid until %s, past NIST's 2030 deprecation of quantum-vulnerable signatures", cert.NotAfter.Format("2006-01-02"))
	}
	if strings.Contains(strings.ToUpper(cert.SignatureAlgorithm.String()), "SHA1") ||
		strings.Contains(strings.ToUpper(cert.SignatureAlgorithm.String()), "MD5") {
		f.Details["classically_weak"] = "true"
		f.Severity = High
		f.Message += "; signed with " + cert.SignatureAlgorithm.String()
	}
	return f
}

func keyLabel(alg string, bits int) string {
	if bits > 0 && (alg == "RSA" || alg == "DSA" || alg == "DH") {
		return fmt.Sprintf("%s-%d", alg, bits)
	}
	return alg
}

func keyFinding(rel string, line int, kd keyDesc, private bool, what string) Finding {
	f := Finding{RuleID: "public-key", Source: SourceKey, Target: rel, Line: line,
		Algorithm: kd.alg, KeySize: kd.bits, Usage: Signature,
		Message: fmt.Sprintf("%s (%s)", what, keyLabel(kd.alg, kd.bits)), Details: map[string]string{}}
	switch CanonicalAlgorithm(kd.alg) {
	case "X25519", "X448", "DH", "ECDH", "ML-KEM":
		f.Usage = KeyExchange
	case "RSA":
		f.Usage = KeyGeneration // could be signing or decryption
	}
	if kd.curve != "" {
		f.Details["curve"] = kd.curve
	}
	if private {
		f.RuleID = "private-key"
		f.Details["private_key"] = "true"
		f.Message += "; a private key is stored in the repository"
	}
	return f
}

func pemFinding(rel string, line int, b *pem.Block) (Finding, bool) {
	switch b.Type {
	case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
		if cert, err := x509.ParseCertificate(b.Bytes); err == nil {
			return certFinding(rel, line, cert), true
		}
		if key, sig, ok := rawCertAlgorithms(b.Bytes); ok {
			return Finding{RuleID: "certificate-public-key", Source: SourceCert, Target: rel, Line: line,
				Algorithm: key, Usage: Certificate,
				Message: fmt.Sprintf("Certificate with a %s key (signed with %s)", key, sig),
				Details: map[string]string{"signature_algorithm": sig}}, true
		}
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		if csr, err := x509.ParseCertificateRequest(b.Bytes); err == nil {
			f := keyFinding(rel, line, describePublicKey(csr.PublicKey), false, "Certificate signing request")
			f.RuleID, f.Usage = "csr-public-key", Certificate
			return f, true
		}
	case "PUBLIC KEY":
		if pub, err := x509.ParsePKIXPublicKey(b.Bytes); err == nil {
			return keyFinding(rel, line, describePublicKey(pub), false, "Public key"), true
		}
		if alg, ok := rawSPKIAlgorithm(b.Bytes); ok {
			return keyFinding(rel, line, keyDesc{alg: alg}, false, "Public key"), true
		}
	case "RSA PUBLIC KEY":
		if pub, err := x509.ParsePKCS1PublicKey(b.Bytes); err == nil {
			return keyFinding(rel, line, describePublicKey(pub), false, "RSA public key"), true
		}
	case "PRIVATE KEY":
		if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
			return keyFinding(rel, line, describePrivateKey(k), true, "Private key"), true
		}
		if alg, ok := rawPKCS8Algorithm(b.Bytes); ok {
			return keyFinding(rel, line, keyDesc{alg: alg}, true, "Private key"), true
		}
	case "RSA PRIVATE KEY":
		kd := keyDesc{alg: "RSA"}
		if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
			kd = describePrivateKey(k)
		}
		return keyFinding(rel, line, kd, true, "RSA private key"), true
	case "EC PRIVATE KEY":
		kd := keyDesc{alg: "ECDSA"}
		if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
			kd = describePrivateKey(k)
		}
		return keyFinding(rel, line, kd, true, "EC private key"), true
	case "DSA PRIVATE KEY":
		return keyFinding(rel, line, keyDesc{alg: "DSA"}, true, "DSA private key"), true
	case "OPENSSH PRIVATE KEY":
		f := opensshPrivateKey(b.Bytes)
		f.Target, f.Line = rel, line
		return f, true
	case "ENCRYPTED PRIVATE KEY":
		return Finding{RuleID: "private-key-encrypted", Source: SourceKey, Target: rel, Line: line,
			Usage: KeyGeneration, Quantum: Unknown, Severity: Low,
			Message: "Encrypted private key; its algorithm is hidden until decrypted. Check it manually.",
			Details: map[string]string{"private_key": "true"}}, true
	case "DH PARAMETERS", "X9.42 DH PARAMETERS":
		var p struct{ P, G *big.Int }
		bits := 0
		if _, err := asn1.Unmarshal(b.Bytes, &p); err == nil && p.P != nil {
			bits = p.P.BitLen()
		}
		return Finding{RuleID: "dh-parameters", Source: SourceKey, Target: rel, Line: line,
			Algorithm: "DH", KeySize: bits, Usage: KeyExchange,
			Message: fmt.Sprintf("Finite-field Diffie-Hellman parameters (%d-bit)", bits)}, true
	case "EC PARAMETERS":
		return Finding{RuleID: "ec-parameters", Source: SourceKey, Target: rel, Line: line,
			Algorithm: "EC", Usage: KeyExchange, Message: "Elliptic-curve parameters"}, true
	}
	return Finding{}, false
}

func opensshPrivateKey(b []byte) Finding {
	f := Finding{RuleID: "private-key", Source: SourceKey, Usage: Signature,
		Details: map[string]string{"private_key": "true", "format": "openssh-key-v1"}}
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(b, []byte(magic)) {
		f.Message = "OpenSSH private key (unreadable header)"
		f.Quantum = Unknown
		return f
	}
	// ciphername, kdfname, kdfoptions, uint32 nkeys, pubkey blob
	rest := b[len(magic):]
	parts := sshStrings(rest, 3)
	if len(parts) == 3 {
		skip := 12 + len(parts[0]) + len(parts[1]) + len(parts[2]) + 4
		if skip <= len(rest) {
			pub := sshStrings(rest[skip:], 1)
			if len(pub) == 1 {
				typ := sshStrings(pub[0], 1)
				if len(typ) == 1 {
					g := sshPublicKeyFinding(string(typ[0]), pub[0])
					f.Algorithm, f.KeySize = g.Algorithm, g.KeySize
					f.Details["ssh_key_type"] = string(typ[0])
				}
			}
		}
		if string(parts[0]) != "none" {
			f.Details["encrypted"] = "true"
		}
	}
	f.Message = fmt.Sprintf("OpenSSH private key (%s); a private key is stored in the repository", keyLabel(CanonicalAlgorithm(f.Algorithm), f.KeySize))
	return f
}

func derFinding(rel string, der []byte) (Finding, bool) {
	if cert, err := x509.ParseCertificate(der); err == nil {
		return certFinding(rel, 0, cert), true
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		return keyFinding(rel, 0, describePublicKey(pub), false, "Public key (DER)"), true
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return keyFinding(rel, 0, describePrivateKey(k), true, "Private key (DER)"), true
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return keyFinding(rel, 0, describePrivateKey(k), true, "RSA private key (DER)"), true
	}
	if key, sig, ok := rawCertAlgorithms(der); ok {
		return Finding{RuleID: "certificate-public-key", Source: SourceCert, Target: rel,
			Algorithm: key, Usage: Certificate,
			Message: fmt.Sprintf("Certificate with a %s key (signed with %s)", key, sig)}, true
	}
	return Finding{}, false
}
