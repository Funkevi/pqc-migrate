package scan

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"regexp"
	"strings"
	"time"
)

// Post-quantum SSH key exchange methods.
var sshPQKex = map[string]bool{
	"mlkem768x25519-sha256":              true, // OpenSSH 9.9+, default in 10.0
	"sntrup761x25519-sha512":             true, // OpenSSH 9.9+ name
	"sntrup761x25519-sha512@openssh.com": true, // OpenSSH 8.5+, default in 9.0
	"mlkem768nistp256-sha256":            true,
	"mlkem1024nistp384-sha384":           true,
}

// Key exchange methods already weak without a quantum computer.
var sshWeakKex = map[string]bool{
	"diffie-hellman-group1-sha1":         true,
	"diffie-hellman-group14-sha1":        true,
	"diffie-hellman-group-exchange-sha1": true,
	"rsa1024-sha1":                       true,
}

var sshWeakSig = map[string]bool{"ssh-rsa": true, "ssh-dss": true, "ssh-rsa-cert-v01@openssh.com": true, "ssh-dss-cert-v01@openssh.com": true}

// IsSSHConfig reports whether a path is an OpenSSH client or server config.
func IsSSHConfig(p string) bool {
	base := strings.ToLower(path.Base(p))
	dir := strings.ToLower(path.Base(path.Dir(p)))
	return base == "sshd_config" || base == "ssh_config" ||
		((dir == "sshd_config.d" || dir == "ssh_config.d") && strings.HasSuffix(base, ".conf"))
}

func sshList(v string) (mode byte, items []string) {
	v = strings.TrimSpace(v)
	if v != "" && strings.ContainsRune("+-^", rune(v[0])) {
		mode, v = v[0], v[1:]
	}
	for _, it := range strings.Split(v, ",") {
		if it = strings.TrimSpace(it); it != "" {
			items = append(items, it)
		}
	}
	return mode, items
}

func sshGlobMatch(pattern, name string) bool {
	ok, err := path.Match(pattern, name)
	return err == nil && ok
}

// ScanSSHConfig checks an sshd_config / ssh_config file.
func ScanSSHConfig(rel string, data []byte) []Finding {
	server := strings.Contains(strings.ToLower(rel), "sshd")
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	var out []Finding
	block := ""
	sawKex := false
	lineNo := 0
	add := func(f Finding) {
		f.Source, f.Target, f.Line, f.Language = SourceSSH, rel, lineNo, "ssh-config"
		if f.Details == nil {
			f.Details = map[string]string{}
		}
		if block != "" {
			f.Details["block"] = block
		}
		out = append(out, f)
	}
	for sc.Scan() {
		lineNo++
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, _ := strings.Cut(strings.Replace(line, "=", " ", 1), " ")
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		ev := line
		switch key {
		case "match", "host":
			block = line
		case "kexalgorithms":
			sawKex = true
			mode, items := sshList(val)
			var pq, weak []string
			for _, it := range items {
				if sshPQKex[it] || strings.Contains(it, "mlkem") || strings.Contains(it, "sntrup") {
					pq = append(pq, it)
				}
				if sshWeakKex[it] {
					weak = append(weak, it)
				}
			}
			switch mode {
			case '-':
				removed := []string{}
				for _, it := range items {
					for k := range sshPQKex {
						if sshGlobMatch(it, k) {
							removed = append(removed, k)
						}
					}
				}
				if len(removed) > 0 {
					add(Finding{RuleID: "ssh-config-kex-removes-pq", Algorithm: "ECDH", Usage: KeyExchange, Severity: High,
						Message: "KexAlgorithms removes post-quantum key exchange (" + strings.Join(removed, ", ") + ")", Evidence: ev})
				}
			case '+', '^':
				if len(pq) > 0 {
					add(Finding{RuleID: "ssh-config-kex-pq", Algorithm: "Hybrid KEM", Usage: KeyExchange,
						Message: "KexAlgorithms adds post-quantum key exchange: " + strings.Join(pq, ", "), Evidence: ev})
				}
			default:
				if len(pq) == 0 {
					add(Finding{RuleID: "ssh-config-kex-classical", Algorithm: CanonicalAlgorithm(items[0]), Usage: KeyExchange, Severity: High,
						Message: "Explicit KexAlgorithms list has no post-quantum method, which overrides OpenSSH's post-quantum defaults", Evidence: ev,
						Details: map[string]string{"kex": strings.Join(items, ",")}})
				} else if !server && !sshPQKex[items[0]] {
					add(Finding{RuleID: "ssh-config-kex-pq-not-first", Algorithm: CanonicalAlgorithm(items[0]), Usage: KeyExchange,
						Severity: Medium, fixedSeverity: true,
						Message: "Client lists " + items[0] + " before the post-quantum methods; the client's order decides, so sessions stay classical", Evidence: ev})
				} else {
					add(Finding{RuleID: "ssh-config-kex-pq", Algorithm: "Hybrid KEM", Usage: KeyExchange,
						Message: "KexAlgorithms includes post-quantum key exchange: " + strings.Join(pq, ", "), Evidence: ev})
				}
			}
			if len(weak) > 0 && mode != '-' {
				add(Finding{RuleID: "ssh-config-kex-weak", Algorithm: "DH", KeySize: 1024, Usage: KeyExchange, Severity: High,
					Message: "KexAlgorithms enables SHA-1 / small-group Diffie-Hellman: " + strings.Join(weak, ", "), Evidence: ev})
			}
		case "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "casignaturealgorithms", "hostbasedacceptedalgorithms":
			mode, items := sshList(val)
			if mode == '-' {
				continue
			}
			var weak []string
			for _, it := range items {
				if sshWeakSig[it] {
					weak = append(weak, it)
				}
			}
			f := Finding{RuleID: "ssh-config-signature-algorithms", Algorithm: CanonicalAlgorithm(items[0]), Usage: Signature,
				Message: fmt.Sprintf("%s allows only classical signature algorithms (%s)", key, strings.Join(items, ", ")), Evidence: ev}
			if len(weak) > 0 {
				f.RuleID = "ssh-config-weak-signature"
				f.Severity = High
				f.Message = fmt.Sprintf("%s enables %s (SHA-1 / DSA signatures)", key, strings.Join(weak, ", "))
				f.Details = map[string]string{"classically_weak": "true"}
			}
			add(f)
		case "hostkey":
			base := strings.ToLower(path.Base(strings.ReplaceAll(val, `\`, "/")))
			alg := ""
			switch {
			case strings.Contains(base, "ed25519"):
				alg = "Ed25519"
			case strings.Contains(base, "ecdsa"):
				alg = "ECDSA"
			case strings.Contains(base, "rsa"):
				alg = "RSA"
			case strings.Contains(base, "dsa"):
				alg = "DSA"
			}
			if alg != "" {
				add(Finding{RuleID: "ssh-config-host-key", Algorithm: alg, Usage: Signature,
					Message: "SSH host key " + val + " uses " + alg, Evidence: ev})
			}
		case "ciphers":
			mode, items := sshList(val)
			if mode == '-' {
				continue
			}
			for _, it := range items {
				if strings.Contains(it, "3des") || strings.Contains(it, "arcfour") || strings.Contains(it, "blowfish") || strings.Contains(it, "cast128") {
					add(Finding{RuleID: "ssh-config-weak-cipher", Algorithm: it, Usage: SymmetricUse, Severity: Medium,
						Message: "Ciphers enables " + it, Evidence: ev})
				}
			}
		}
	}
	if !sawKex && server {
		lineNo = 0
		block = ""
		add(Finding{RuleID: "ssh-config-kex-default", Algorithm: "Hybrid KEM", Usage: KeyExchange,
			Message: "No KexAlgorithms set: OpenSSH defaults apply (post-quantum sntrup761x25519 since 9.0, mlkem768x25519 since 9.9). Confirm the installed version with `pqscan ssh` against the live server."})
	}
	return out
}

// SSHReport is what a live SSH probe learned.
type SSHReport struct {
	Target   string   `json:"target"`
	Banner   string   `json:"banner,omitempty"`
	Kex      []string `json:"kex_algorithms,omitempty"`
	HostKeys []string `json:"host_key_algorithms,omitempty"`
	Ciphers  []string `json:"ciphers,omitempty"`
	MACs     []string `json:"macs,omitempty"`
	PQKex    []string `json:"pq_kex,omitempty"`
	Error    string   `json:"error,omitempty"`
}

var opensshVersionRE = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`)

// ReadKexInit connects, swaps version banners and reads the server's
// SSH_MSG_KEXINIT, which lists everything it supports, in the clear.
func ReadKexInit(target string, timeout time.Duration) (SSHReport, error) {
	if !strings.Contains(target, ":") {
		target += ":22"
	}
	rep := SSHReport{Target: target}
	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return rep, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(conn)
	for i := 0; ; i++ {
		if i > 50 {
			return rep, errors.New("no SSH banner")
		}
		line, err := br.ReadString('\n')
		if err != nil {
			return rep, fmt.Errorf("reading banner: %w", err)
		}
		if strings.HasPrefix(line, "SSH-") {
			rep.Banner = strings.TrimSpace(line)
			break
		}
	}
	if _, err := io.WriteString(conn, "SSH-2.0-pqscan_1.0\r\n"); err != nil {
		return rep, err
	}
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return rep, fmt.Errorf("reading KEXINIT: %w", err)
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	if plen < 2 || plen > 256*1024 {
		return rep, fmt.Errorf("implausible packet length %d", plen)
	}
	body := make([]byte, plen-1)
	if _, err := io.ReadFull(br, body); err != nil {
		return rep, fmt.Errorf("reading KEXINIT: %w", err)
	}
	pad := int(hdr[4])
	if pad >= len(body) {
		return rep, errors.New("bad padding")
	}
	payload := body[:len(body)-pad]
	if len(payload) < 17 || payload[0] != 20 {
		return rep, fmt.Errorf("expected SSH_MSG_KEXINIT, got message %d", payload[0])
	}
	lists := sshStrings(payload[17:], 10)
	if len(lists) < 6 {
		return rep, errors.New("truncated KEXINIT")
	}
	split := func(b []byte) []string {
		if len(b) == 0 {
			return nil
		}
		return strings.Split(string(b), ",")
	}
	rep.Kex = split(lists[0])
	rep.HostKeys = split(lists[1])
	rep.Ciphers = split(lists[2])
	rep.MACs = split(lists[4])
	for _, k := range rep.Kex {
		if sshPQKex[k] {
			rep.PQKex = append(rep.PQKex, k)
		}
	}
	return rep, nil
}

// ScanSSH probes a live SSH server.
func ScanSSH(target string, timeout time.Duration) ([]Finding, SSHReport) {
	if timeout == 0 {
		timeout = 8 * time.Second
	}
	rep, err := ReadKexInit(target, timeout)
	if err != nil {
		rep.Error = err.Error()
		return []Finding{{RuleID: "ssh-unreachable", Source: SourceSSH, Target: rep.Target, Quantum: Unknown,
			Usage: Protocol, Message: "SSH probe failed: " + err.Error()}}, rep
	}
	var out []Finding
	add := func(f Finding) {
		f.Source, f.Target = SourceSSH, rep.Target
		if f.Details == nil {
			f.Details = map[string]string{}
		}
		f.Details["banner"] = rep.Banner
		Assess(&f)
		out = append(out, f)
	}
	if len(rep.PQKex) == 0 {
		msg := "SSH server offers no post-quantum key exchange; recorded sessions can be decrypted later"
		if m := opensshVersionRE.FindStringSubmatch(rep.Banner); m != nil {
			msg += fmt.Sprintf(" (OpenSSH %s.%s: upgrade to 9.9+ for mlkem768x25519-sha256)", m[1], m[2])
		}
		add(Finding{RuleID: "ssh-classical-key-exchange", Algorithm: CanonicalAlgorithm(rep.Kex[0]), Usage: KeyExchange,
			Severity: Critical, Message: msg, Details: map[string]string{"kex": strings.Join(rep.Kex, ",")}})
	} else {
		add(Finding{RuleID: "ssh-pq-key-exchange", Algorithm: "Hybrid KEM", Usage: KeyExchange,
			Message: "SSH server supports post-quantum key exchange: " + strings.Join(rep.PQKex, ", "),
			Details: map[string]string{"kex": strings.Join(rep.Kex, ",")}})
	}
	var weak []string
	for _, k := range rep.Kex {
		if sshWeakKex[k] {
			weak = append(weak, k)
		}
	}
	if len(weak) > 0 {
		add(Finding{RuleID: "ssh-weak-key-exchange", Algorithm: "DH", KeySize: 1024, Usage: KeyExchange, Severity: High,
			Message: "SSH server still offers SHA-1 / small-group Diffie-Hellman: " + strings.Join(weak, ", ")})
	}
	for _, hk := range rep.HostKeys {
		if strings.HasPrefix(hk, "rsa-sha2-") && contains(rep.HostKeys, "ssh-rsa") {
			continue // reported once under ssh-rsa
		}
		f := Finding{RuleID: "ssh-host-key", Algorithm: hk, Usage: Signature,
			Message: "SSH host key algorithm " + hk}
		if sshWeakSig[hk] {
			f.Severity = High
			f.Details = map[string]string{"classically_weak": "true"}
			f.Message += " (SHA-1 / DSA signatures)"
		}
		add(f)
	}
	return out, rep
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
