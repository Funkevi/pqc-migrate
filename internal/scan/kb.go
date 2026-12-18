package scan

import (
	"fmt"
	"strings"
)

// The knowledge base: what each algorithm is, how a quantum computer affects
// it, and what to migrate to.

type algInfo struct {
	Quantum Quantum
	// ClassicallyWeak is set for algorithms that are already unsafe today,
	// with no quantum computer needed (1024-bit RSA, DSA, SHA-1, 3DES, ...).
	ClassicallyWeak bool
	Family          string
}

var algorithms = map[string]algInfo{
	"RSA":        {Vulnerable, false, "integer factorisation"},
	"DSA":        {Vulnerable, true, "finite-field discrete log"},
	"DH":         {Vulnerable, false, "finite-field discrete log"},
	"ElGamal":    {Vulnerable, false, "finite-field discrete log"},
	"ECDSA":      {Vulnerable, false, "elliptic-curve discrete log"},
	"ECDH":       {Vulnerable, false, "elliptic-curve discrete log"},
	"EC":         {Vulnerable, false, "elliptic-curve discrete log"},
	"Ed25519":    {Vulnerable, false, "elliptic-curve discrete log"},
	"Ed448":      {Vulnerable, false, "elliptic-curve discrete log"},
	"X25519":     {Vulnerable, false, "elliptic-curve discrete log"},
	"X448":       {Vulnerable, false, "elliptic-curve discrete log"},
	"ML-KEM":     {Safe, false, "module lattice (FIPS 203)"},
	"ML-DSA":     {Safe, false, "module lattice (FIPS 204)"},
	"SLH-DSA":    {Safe, false, "stateless hash-based (FIPS 205)"},
	"LMS/XMSS":   {Safe, false, "stateful hash-based (SP 800-208)"},
	"HQC":        {Safe, false, "code-based"},
	"FrodoKEM":   {Safe, false, "unstructured lattice"},
	"NTRU Prime": {Safe, false, "lattice"},
	"Hybrid KEM": {Hybrid, false, "classical + ML-KEM"},
	"AES-128":    {Weakened, false, "symmetric (Grover)"},
	"AES-256":    {Safe, false, "symmetric"},
	"3DES":       {Weakened, true, "symmetric, 64-bit block"},
	"RC4":        {Weakened, true, "symmetric, broken"},
	"SHA-1":      {Weakened, true, "hash, collisions found"},
	"MD5":        {Weakened, true, "hash, collisions found"},
}

// CanonicalAlgorithm maps the many spellings seen in code, configs and
// protocols to one name from the table above.
func CanonicalAlgorithm(raw string) string {
	r := strings.ToLower(strings.TrimSpace(raw))
	r = strings.Trim(r, `"'`)
	switch {
	case r == "":
		return ""
	case strings.Contains(r, "mlkem") && (strings.Contains(r, "x25519") || strings.Contains(r, "p256") || strings.Contains(r, "secp") || strings.Contains(r, "nistp")),
		strings.Contains(r, "sntrup761x25519"), strings.Contains(r, "kyber") && strings.Contains(r, "x25519"):
		return "Hybrid KEM"
	case strings.Contains(r, "ml-kem"), strings.Contains(r, "mlkem"), strings.Contains(r, "kyber"):
		return "ML-KEM"
	case strings.Contains(r, "ml-dsa"), strings.Contains(r, "mldsa"), strings.Contains(r, "dilithium"):
		return "ML-DSA"
	case strings.Contains(r, "slh-dsa"), strings.Contains(r, "slhdsa"), strings.Contains(r, "sphincs"):
		return "SLH-DSA"
	case strings.Contains(r, "xmss"), r == "lms", strings.HasPrefix(r, "lms-"), strings.HasPrefix(r, "lms_"):
		return "LMS/XMSS"
	case strings.Contains(r, "sntrup"):
		return "NTRU Prime"
	case strings.Contains(r, "hqc"):
		return "HQC"
	case strings.Contains(r, "frodo"):
		return "FrodoKEM"
	case strings.Contains(r, "ecdiffiehellman"), strings.Contains(r, "ecies"):
		return "ECDH"
	case strings.Contains(r, "ed25519"), r == "eddsa":
		return "Ed25519"
	case strings.Contains(r, "ed448"):
		return "Ed448"
	case strings.Contains(r, "x25519"), strings.Contains(r, "curve25519"), r == "xdh":
		return "X25519"
	case strings.Contains(r, "x448"):
		return "X448"
	case strings.Contains(r, "ecdsa"), r == "es256", r == "es384", r == "es512", r == "es256k":
		return "ECDSA"
	case strings.Contains(r, "ecdh"), strings.Contains(r, "ecmqv"):
		return "ECDH"
	case strings.Contains(r, "dsa") && !strings.Contains(r, "rsa"), r == "ssh-dss", r == "dss":
		return "DSA"
	case strings.Contains(r, "rsa"), r == "rs256", r == "rs384", r == "rs512", r == "ps256", r == "ps384", r == "ps512":
		return "RSA"
	case strings.Contains(r, "elgamal"):
		return "ElGamal"
	case strings.HasPrefix(r, "diffie-hellman"), strings.Contains(r, "diffiehellman"), r == "dh", r == "dhe", r == "dhx", r == "dhm", r == "dhparam",
		strings.HasPrefix(r, "ffdhe"), strings.Contains(r, "modp"):
		return "DH"
	case r == "ec", r == "k256", r == "ecparam", strings.HasPrefix(r, "ecc"), strings.HasPrefix(r, "ec_"), strings.Contains(r, "secp"), strings.Contains(r, "prime256"), strings.Contains(r, "nistp"),
		strings.Contains(r, "brainpool"), r == "p256", r == "p-256", r == "p384", r == "p-384", r == "p521", r == "p-521", r == "ecc":
		return "EC"
	case strings.Contains(r, "3des"), strings.Contains(r, "des-ede"), strings.Contains(r, "tripledes"):
		return "3DES"
	case strings.Contains(r, "rc4"), strings.Contains(r, "arcfour"):
		return "RC4"
	case strings.Contains(r, "aes128"), strings.Contains(r, "aes-128"), strings.Contains(r, "aes_128"):
		return "AES-128"
	case strings.Contains(r, "aes256"), strings.Contains(r, "aes-256"), strings.Contains(r, "aes_256"):
		return "AES-256"
	case strings.Contains(r, "sha1"), strings.Contains(r, "sha-1"):
		return "SHA-1"
	case strings.Contains(r, "md5"):
		return "MD5"
	}
	return raw
}

// QuantumStatus returns the status of a canonical algorithm name.
func QuantumStatus(alg string) Quantum {
	if info, ok := algorithms[alg]; ok {
		return info.Quantum
	}
	return Unknown
}

// Assess fills in Quantum, Severity (unless the scanner already chose a
// higher one) and Remediation from the algorithm, usage and key size.
func Assess(f *Finding) {
	if f.Algorithm != "" {
		f.Algorithm = CanonicalAlgorithm(f.Algorithm)
	}
	info, known := algorithms[f.Algorithm]
	if f.Quantum == "" {
		if known {
			f.Quantum = info.Quantum
		} else {
			f.Quantum = Unknown
		}
	}
	weak := info.ClassicallyWeak
	if f.Algorithm == "RSA" && f.KeySize > 0 && f.KeySize < 2048 {
		weak = true
	}
	if f.Algorithm == "DH" && f.KeySize > 0 && f.KeySize < 2048 {
		weak = true
	}
	if weak {
		if f.Details == nil {
			f.Details = map[string]string{}
		}
		f.Details["classically_weak"] = "true"
	}

	sev := Info
	switch f.Quantum {
	case Vulnerable:
		switch f.Usage {
		case KeyExchange, Encryption, Protocol:
			sev = High
		default:
			sev = Medium
		}
		if weak {
			sev = High
		}
	case Weakened:
		sev = Low
		if weak {
			sev = Medium
		}
	case Unknown:
		sev = Low
	}
	if !f.fixedSeverity && sev > f.Severity {
		f.Severity = sev
	}
	if f.InTest && f.Severity > Low {
		f.Severity = Low
	}
	if f.Remediation == "" {
		f.Remediation = remediation(f.Algorithm, f.Usage, f.Source, weak)
	}
}

func remediation(alg string, usage Usage, src Source, weak bool) string {
	prefix := ""
	if weak {
		prefix = "Already weak against classical attacks: fix now. "
	}
	switch QuantumStatus(alg) {
	case Safe, Hybrid:
		return "Quantum-safe. Keep the algorithm configurable so it can be updated."
	case Weakened:
		switch alg {
		case "AES-128":
			return "Grover's algorithm halves the effective key length; use AES-256 for data that must stay secret for years (CNSA 2.0)."
		case "SHA-1", "MD5":
			return prefix + "Replace with SHA-256/SHA-384 or SHA3."
		default:
			return prefix + "Replace with AES-256-GCM or ChaCha20-Poly1305."
		}
	}
	switch src {
	case SourceSSH:
		if usage == KeyExchange || usage == Protocol {
			return "Put mlkem768x25519-sha256 (OpenSSH 9.9+, default in 10.0) or sntrup761x25519-sha512 (OpenSSH 9.0+) first in KexAlgorithms. Recorded SSH sessions are decryptable later otherwise."
		}
		return prefix + "OpenSSH has no standard post-quantum host-key or user-key algorithm yet. Use ssh-ed25519, drop ssh-rsa (SHA-1) and ssh-dss, and keep keys rotatable for when ML-DSA SSH keys land."
	case SourceTLS:
		if usage == KeyExchange || usage == Protocol || usage == Encryption {
			return "Enable the hybrid group X25519MLKEM768 on the server (OpenSSL 3.5+, BoringSSL, Go 1.24+, rustls, recent nginx/Caddy builds) and require TLS 1.3. Traffic recorded today is decryptable once a quantum computer exists."
		}
	}
	switch usage {
	case KeyExchange, Protocol:
		return prefix + "Replace with hybrid key exchange X25519MLKEM768 (ML-KEM-768, FIPS 203, combined with X25519). Read the algorithm choice from configuration so it can change again."
	case Encryption:
		return prefix + "Stop using public-key encryption for key transport. Use a KEM: ML-KEM-768 in a hybrid with X25519 (e.g. HPKE with an ML-KEM suite). Re-encrypt long-lived data."
	case Signature:
		return prefix + "Plan a move to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for firmware/root keys. Use composite ML-DSA+ECDSA during transition. Make the signature algorithm a configuration value."
	case Certificate:
		return prefix + "Reissue on crypto-agile tooling. Certificates valid beyond 2030 should move to ML-DSA or composite certificates; keep validity short so the next swap is easy."
	case KeyGeneration:
		return prefix + fmt.Sprintf("%s keys are breakable by Shor's algorithm. For key agreement use X25519MLKEM768 / ML-KEM-768; for signatures use ML-DSA-65. Avoid hard-coding the algorithm.", alg)
	}
	return prefix + "Inventory this use and plan replacement with an ML-KEM (FIPS 203) or ML-DSA (FIPS 204) based alternative."
}
