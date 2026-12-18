// Command pqbench benchmarks hybrid post-quantum key exchange against
// classical TLS: latency, bytes on the wire and TCP segments, on emulated
// loopback and against real public servers, plus raw KEM costs and an
// OpenSSL 3.5 interop check. Every number comes from a real handshake.
//
//	pqbench                                            # loopback suites
//	pqbench -remote cloudflare.com,www.google.com -out results
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"pqcmigrate/internal/bench"
)

func main() {
	n := flag.Int("n", 300, "handshakes per configuration on loopback")
	nRemote := flag.Int("n-remote", 20, "handshakes per group per real server")
	remote := flag.String("remote", "", "real TLS servers to compare X25519 vs X25519MLKEM768 against (comma-separated)")
	warm := flag.Int("warmup", 10, "warm-up handshakes (not measured)")
	suites := flag.String("suite", "tls,pqhs,kem,openssl", "suites to run: tls,pqhs,kem,openssl")
	out := flag.String("out", "", "directory for bench.json, bench.md and SVG charts")
	flag.Parse()

	want := map[string]bool{}
	for _, s := range strings.Split(*suites, ",") {
		want[strings.TrimSpace(s)] = true
	}
	rep := &bench.Report{Generated: time.Now().Format("2006-01-02 15:04"), GoVersion: runtime.Version(),
		CPU: fmt.Sprintf("%s/%s, %d CPUs", runtime.GOOS, runtime.GOARCH, runtime.NumCPU()), Iter: *n}

	line := func(r bench.Result) {
		fmt.Printf("  %-8s %-38s p50 %8.2f ms  p95 %8.2f ms  C→S %5d B  S→C %6d B  CH %d seg  rtt %d\n",
			r.Profile, r.Name, r.P50Ms, r.P95Ms, r.ClientSent, r.ServerSent, r.ClientHelloSegs, r.RoundTrips)
	}
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	if want["tls"] {
		fmt.Println("TLS 1.3 (crypto/tls), full handshakes, no resumption")
		for _, c := range bench.DefaultTLSConfigs {
			r, err := bench.RunTLS(c, *n, *warm)
			if err != nil {
				fail(err)
			}
			rep.TLS = append(rep.TLS, r)
			line(r)
		}
	}
	if want["pqhs"] {
		fmt.Println("\npqhs demo protocol")
		for _, c := range bench.DefaultPQHSConfigs() {
			r, err := bench.RunPQHS(c, *n, *warm)
			if err != nil {
				fail(err)
			}
			rep.PQHS = append(rep.PQHS, r)
			line(r)
		}
	}
	if *remote != "" {
		fmt.Printf("\nReal servers over the internet (%d interleaved handshakes per group, certificates verified)\n", *nRemote)
		for _, h := range strings.Split(*remote, ",") {
			rr := bench.RunRemote(strings.TrimSpace(h), *nRemote)
			rep.Remote = append(rep.Remote, rr)
			switch {
			case rr.Classical.N == 0:
				fmt.Printf("  %-28s error: %s\n", rr.Host, rr.Error)
			case !rr.Supported:
				fmt.Printf("  %-28s tcp %6.1f ms  X25519 %6.1f ms  X25519MLKEM768 not supported (%s)\n", rr.Host, rr.TCPms, rr.Classical.P50Ms, rr.Error)
			default:
				fmt.Printf("  %-28s tcp %6.1f ms  X25519 %6.1f ms (%5d B)  X25519MLKEM768 %6.1f ms (%5d B)  ClientHello %d → %d B\n", rr.Host, rr.TCPms,
					rr.Classical.P50Ms, rr.Classical.TotalBytes, rr.Hybrid.P50Ms, rr.Hybrid.TotalBytes, rr.Classical.ClientHelloBytes, rr.Hybrid.ClientHelloBytes)
			}
		}
	}
	if want["kem"] {
		fmt.Println("\nKEM operations (one core)")
		rep.KEMs = bench.RunKEMs()
		for _, k := range rep.KEMs {
			fmt.Printf("  %-22s keygen %7.1f µs  encaps %7.1f µs  decaps %7.1f µs  wire %5d B\n", k.Scheme, k.KeygenUs, k.EncapsUs, k.DecapsUs, k.WireBytes)
		}
	}
	var interop []bench.InteropResult
	if want["openssl"] {
		v := bench.OpenSSLVersion()
		fmt.Printf("\nOpenSSL interop (%s)\n", v)
		dir := filepath.Join("out", "openssl-interop")
		if *out != "" {
			dir = filepath.Join(*out, "openssl-interop")
		}
		res, err := bench.OpenSSLInterop(dir)
		if err != nil {
			fmt.Println("  skipped:", err)
		}
		for _, r := range res {
			mark := "FAIL"
			if r.OK {
				mark = "ok  "
			}
			fmt.Printf("  %s %-32s %-18s %s\n", mark, r.Direction, r.Group, r.Detail)
		}
		interop = res
		if *out != "" {
			os.RemoveAll(dir) // only test keys were written there
		}
	}

	if *out != "" {
		os.MkdirAll(*out, 0o755)
		write := func(name string, f func(*os.File)) {
			fh, err := os.Create(filepath.Join(*out, name))
			if err != nil {
				fail(err)
			}
			f(fh)
			fh.Close()
			fmt.Println("  wrote", filepath.Join(*out, name))
		}
		fmt.Println()
		write("bench.json", func(f *os.File) {
			e := json.NewEncoder(f)
			e.SetIndent("", "  ")
			e.Encode(struct {
				*bench.Report
				Interop []bench.InteropResult `json:"openssl_interop,omitempty"`
				OpenSSL string                `json:"openssl_version,omitempty"`
			}{rep, interop, bench.OpenSSLVersion()})
		})
		write("bench.md", func(f *os.File) {
			rep.WriteMarkdown(f)
			if len(interop) > 0 {
				fmt.Fprintf(f, "\n## OpenSSL interop (%s)\n\n| Direction | Group | Result | Detail |\n|---|---|---|---|\n", bench.OpenSSLVersion())
				for _, r := range interop {
					fmt.Fprintf(f, "| %s | %s | %v | %s |\n", r.Direction, r.Group, r.OK, r.Detail)
				}
			}
		})
		if len(rep.TLS) > 0 {
			write("tls-bytes.svg", func(f *os.File) { rep.BytesChart(f) })
			write("tls-latency.svg", func(f *os.File) { rep.LatencyChart(f) })
		}
		if len(rep.Remote) > 0 {
			write("internet.svg", func(f *os.File) { rep.RemoteChart(f) })
		}
		if len(rep.KEMs) > 0 {
			write("kem-cpu.svg", func(f *os.File) { rep.KEMChart(f) })
		}
	}
}
