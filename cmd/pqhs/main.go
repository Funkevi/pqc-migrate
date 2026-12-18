// Command pqhs runs the hybrid post-quantum demo channel.
//
//	pqhs keygen --sig ml-dsa-65 --out server          # server.key + server.pub
//	pqhs server --listen 127.0.0.1:9443 --key server.key --kem X25519MLKEM768,X25519
//	pqhs client --connect 127.0.0.1:9443 --pin server.pub --kem X25519MLKEM768 --msg "hello"
//	pqhs schemes                                       # list registered KEMs
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"pqcmigrate/internal/kem"
	"pqcmigrate/internal/pqhs"
)

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: pqhs keygen|server|client|schemes [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "server":
		err = server(os.Args[2:])
	case "client":
		err = client(os.Args[2:])
	case "schemes":
		fmt.Printf("%-22s %-7s %-6s %-7s %7s %7s %4s\n", "KEM", "id", "PQ", "hybrid", "pk", "ct", "ss")
		for _, s := range kem.All() {
			fmt.Printf("%-22s 0x%04x %-6v %-7v %7d %7d %4d\n", s.Name(), s.ID(), s.QuantumSafe(), s.Hybrid(), s.PublicKeySize(), s.CiphertextSize(), s.SharedSecretSize())
		}
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	sig := fs.String("sig", "ml-dsa-65", "signature scheme: ml-dsa-44|ml-dsa-65|ml-dsa-87|ed25519|ecdsa")
	out := fs.String("out", "server", "output prefix (<out>.key, <out>.pub)")
	fs.Parse(args)
	s, err := pqhs.ParseSignatureScheme(*sig)
	if err != nil {
		return err
	}
	id, err := pqhs.GenerateIdentity(s)
	if err != nil {
		return err
	}
	if err := pqhs.SaveIdentity(id, *out+".key", *out+".pub"); err != nil {
		return err
	}
	pub, _ := id.PublicKeyDER()
	fmt.Printf("wrote %s.key and %s.pub (%s, fingerprint %s)\n", *out, *out, pqhs.SignatureName(s), pqhs.Fingerprint(pub)[:32])
	return nil
}

func server(args []string) error {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:9443", "listen address")
	keyPath := fs.String("key", "server.key", "identity private key (from pqhs keygen)")
	kems := fs.String("kem", "X25519MLKEM768,X25519", "KEMs in server preference order")
	fs.Parse(args)
	schemes, err := kem.ParseList(*kems)
	if err != nil {
		return err
	}
	id, err := pqhs.LoadIdentity(*keyPath)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	log.Printf("pqhs echo server on %s · identity %s · KEM preference %s", ln.Addr(), pqhs.SignatureName(id.Scheme), names(schemes))
	for {
		raw, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer raw.Close()
			raw.SetDeadline(time.Now().Add(30 * time.Second))
			c, err := pqhs.Server(raw, &pqhs.ServerConfig{Schemes: schemes, Identity: id})
			if err != nil {
				log.Printf("%s handshake failed: %v", raw.RemoteAddr(), err)
				return
			}
			st := c.State()
			log.Printf("%s handshake ok · %s%s · %s · sent %d B · recv %d B · %s", raw.RemoteAddr(), st.Scheme.Name(),
				pq(st.Scheme), pqhs.SignatureName(st.SignatureScheme), st.BytesSent, st.BytesReceived, st.Duration.Round(time.Microsecond))
			br := bufio.NewReader(c)
			for {
				line, err := br.ReadString('\n')
				if line != "" {
					log.Printf("%s says %q (decrypted)", raw.RemoteAddr(), strings.TrimSpace(line))
					io.WriteString(c, "echo: "+line)
				}
				if err != nil {
					return
				}
			}
		}()
	}
}

func client(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	addr := fs.String("connect", "127.0.0.1:9443", "server address")
	pin := fs.String("pin", "server.pub", "pinned server public key")
	kems := fs.String("kem", "X25519MLKEM768,X25519", "KEMs in client preference order (first gets a key share)")
	sigs := fs.String("sig", "", "accepted signature schemes (default: all)")
	requirePQ := fs.Bool("require-pq", false, "refuse a session without quantum-safe key exchange")
	msg := fs.String("msg", "hello, post-quantum world", "message to send")
	fs.Parse(args)
	schemes, err := kem.ParseList(*kems)
	if err != nil {
		return err
	}
	var sigList []uint16
	if *sigs != "" {
		for _, s := range strings.Split(*sigs, ",") {
			v, err := pqhs.ParseSignatureScheme(s)
			if err != nil {
				return err
			}
			sigList = append(sigList, v)
		}
	}
	pub, err := pqhs.LoadPublicKey(*pin)
	if err != nil {
		return err
	}
	raw, err := net.DialTimeout("tcp", *addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer raw.Close()
	c, err := pqhs.Client(raw, &pqhs.ClientConfig{Schemes: schemes, SignatureSchemes: sigList, ServerKey: pub, RequireQuantumSafe: *requirePQ})
	if err != nil {
		return err
	}
	st := c.State()
	fmt.Printf("handshake ok\n  key exchange   %s%s\n  server auth    %s (pinned key %s…)\n  hello retry    %v\n  round trips    %d\n  bytes sent     %d\n  bytes received %d\n  time           %s\n",
		st.Scheme.Name(), pq(st.Scheme), pqhs.SignatureName(st.SignatureScheme), pqhs.Fingerprint(pub)[:16], st.HelloRetry, st.RoundTrips(),
		st.BytesSent, st.BytesReceived, st.Duration.Round(time.Microsecond))
	if _, err := io.WriteString(c, *msg+"\n"); err != nil {
		return err
	}
	reply, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return err
	}
	fmt.Printf("  server replied %q (AES-256-GCM)\n", strings.TrimSpace(reply))
	return nil
}

func names(ss []kem.Scheme) string {
	var out []string
	for _, s := range ss {
		out = append(out, s.Name())
	}
	return strings.Join(out, " > ")
}

func pq(s kem.Scheme) string {
	switch {
	case s.Hybrid():
		return " (hybrid, quantum-safe)"
	case s.QuantumSafe():
		return " (post-quantum)"
	}
	return " (classical, quantum-vulnerable)"
}
