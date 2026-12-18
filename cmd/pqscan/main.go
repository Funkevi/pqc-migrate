// Command pqscan finds quantum-vulnerable cryptography in code, certificates,
// TLS endpoints and SSH configurations, and writes a migration report.
//
//	pqscan scan ./repo --tls example.com:443 --ssh git.example.com:22 --out report --format html,md,json,sarif
//	pqscan rules
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"pqcmigrate/internal/report"
	"pqcmigrate/internal/scan"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, strings.Split(v, ",")...); return nil }

const usage = `pqscan - find quantum-vulnerable cryptography and plan the migration

Usage:
  pqscan scan [paths...] [--tls host:port]... [--ssh host:port]... [flags]
  pqscan rules             list the detection rules
  pqscan version

Scan flags:
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		scanFlags(io.Discard).PrintDefaults()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "rules":
		listRules(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("%s %s\n", report.ToolName, report.ToolVersion)
	case "scan":
		os.Exit(runScan(os.Args[2:]))
	case "help", "-h", "--help":
		fmt.Fprint(os.Stderr, usage)
		scanFlags(io.Discard).PrintDefaults()
	default:
		os.Exit(runScan(os.Args[1:]))
	}
}

type opts struct {
	fs        *flag.FlagSet
	tls, ssh  multi
	rules     multi
	out       string
	formats   string
	failOn    string
	skipTests bool
	noColor   bool
	quiet     bool
	timeout   time.Duration
	top       int
}

var o opts

func scanFlags(out io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Var(&o.tls, "tls", "TLS endpoint host[:port] to probe (repeatable, comma-separated)")
	fs.Var(&o.ssh, "ssh", "SSH endpoint host[:port] to probe (repeatable, comma-separated)")
	fs.Var(&o.rules, "rules", "extra rule file or directory (repeatable)")
	fs.StringVar(&o.out, "out", "", "write reports to <out>.<ext> (e.g. --out reports/pq)")
	fs.StringVar(&o.formats, "format", "html,md,json", "report formats: html,md,json,sarif")
	fs.StringVar(&o.failOn, "fail-on", "", "exit 1 if any finding is at least this severity (for CI)")
	fs.BoolVar(&o.skipTests, "skip-tests", false, "drop findings in test code instead of down-ranking them")
	fs.BoolVar(&o.noColor, "no-color", false, "disable colour output")
	fs.BoolVar(&o.quiet, "quiet", false, "only print the summary")
	fs.DurationVar(&o.timeout, "timeout", 8*time.Second, "network timeout per probe")
	fs.IntVar(&o.top, "top", 25, "findings to print to the console")
	o.fs = fs
	return fs
}

// parseInterleaved lets flags and paths appear in any order.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func runScan(args []string) int {
	fs := scanFlags(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage); fs.PrintDefaults() }
	paths, err := parseInterleaved(fs, args)
	if err != nil {
		return 2
	}
	if len(paths) == 0 && len(o.tls) == 0 && len(o.ssh) == 0 {
		paths = []string{"."}
	}
	color := !o.noColor && isTerminal()
	rs, err := scan.LoadRules(o.rules...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rules:", err)
		return 2
	}

	var all []scan.Finding
	var targets []string
	var stats *scan.Stats
	for _, p := range paths {
		f, st, err := scan.ScanPath(p, scan.CodeOptions{Rules: rs, SkipTests: o.skipTests})
		if err != nil {
			fmt.Fprintln(os.Stderr, "scan:", err)
			return 2
		}
		targets = append(targets, p)
		if len(paths) > 1 {
			for i := range f {
				f[i].Target = filepath.ToSlash(filepath.Join(filepath.Base(p), f[i].Target))
			}
		}
		all = append(all, f...)
		if stats == nil {
			stats = &st
		} else {
			stats.Files += st.Files
			stats.Lines += st.Lines
			stats.Bytes += st.Bytes
			stats.Skipped += st.Skipped
			stats.Duration += st.Duration
			for k, v := range st.ByLanguage {
				stats.ByLanguage[k] += v
			}
		}
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	var tlsReps []scan.TLSReport
	var sshReps []scan.SSHReport
	for _, t := range o.tls {
		wg.Add(1)
		go func(t string) {
			defer wg.Done()
			f, rep := scan.ScanTLS(t, scan.TLSOptions{Timeout: o.timeout})
			mu.Lock()
			all, tlsReps, targets = append(all, f...), append(tlsReps, rep), append(targets, "tls://"+rep.Target)
			mu.Unlock()
		}(strings.TrimSpace(t))
	}
	for _, t := range o.ssh {
		wg.Add(1)
		go func(t string) {
			defer wg.Done()
			f, rep := scan.ScanSSH(t, o.timeout)
			mu.Lock()
			all, sshReps, targets = append(all, f...), append(sshReps, rep), append(targets, "ssh://"+rep.Target)
			mu.Unlock()
		}(strings.TrimSpace(t))
	}
	wg.Wait()

	rep := report.New(targets, all)
	rep.Code, rep.TLS, rep.SSH = stats, tlsReps, sshReps
	printConsole(rep, color)

	if o.out != "" {
		if dir := filepath.Dir(o.out); dir != "." {
			os.MkdirAll(dir, 0o755)
		}
		for _, format := range strings.Split(o.formats, ",") {
			format = strings.TrimSpace(strings.ToLower(format))
			ext := map[string]string{"markdown": "md", "md": "md", "json": "json", "sarif": "sarif", "html": "html"}[format]
			if ext == "" {
				fmt.Fprintln(os.Stderr, "unknown format:", format)
				return 2
			}
			name := o.out + "." + ext
			f, err := os.Create(name)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
			switch ext {
			case "md":
				err = rep.WriteMarkdown(f)
			case "json":
				err = rep.WriteJSON(f)
			case "sarif":
				err = rep.WriteSARIF(f)
			case "html":
				err = rep.WriteHTML(f)
			}
			f.Close()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
			fmt.Printf("  wrote %s\n", name)
		}
	}

	if o.failOn != "" {
		min, err := scan.ParseSeverity(o.failOn)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		for _, f := range rep.Findings {
			if f.Severity >= min && f.Quantum != scan.Safe && f.Quantum != scan.Hybrid {
				return 1
			}
		}
	}
	return 0
}

func isTerminal() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func printConsole(r *report.Report, color bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	sevColor := map[scan.Severity]string{scan.Critical: "1;41;97", scan.High: "1;31", scan.Medium: "1;33", scan.Low: "1;34", scan.Info: "1;32"}
	s := r.Summary
	fmt.Println(c("1;36", "pqscan "+report.ToolVersion) + " · post-quantum cryptography inventory")
	if r.Code != nil {
		fmt.Printf("  scanned %d files, %d lines in %s\n", r.Code.Files, r.Code.Lines, r.Code.Duration.Round(time.Millisecond))
	}
	for _, t := range r.TLS {
		pq := []string{}
		for g := range t.PQGroups {
			pq = append(pq, g)
		}
		state := c("1;31", "classical only")
		if len(pq) > 0 {
			state = c("1;32", "post-quantum: "+strings.Join(pq, ","))
		}
		if !t.Reachable {
			state = c("2", "unreachable")
		}
		fmt.Printf("  tls %-28s %-8s %-16s %s\n", t.Target, t.Version, t.NegotiatedKEX, state)
	}
	for _, t := range r.SSH {
		state := c("1;31", "classical only")
		if len(t.PQKex) > 0 {
			state = c("1;32", "post-quantum: "+strings.Join(t.PQKex, ","))
		}
		if t.Error != "" {
			state = c("2", "unreachable")
		}
		fmt.Printf("  ssh %-28s %-24s %s\n", t.Target, t.Banner, state)
	}
	if !o.quiet {
		fmt.Println()
		n := 0
		for _, f := range r.Findings {
			if f.Quantum == scan.Safe || f.Quantum == scan.Hybrid {
				continue
			}
			if n == o.top {
				fmt.Printf("  … %d more in the report\n", s.Actionable-o.top)
				break
			}
			n++
			loc := f.Location()
			if len(loc) > 46 {
				loc = "…" + loc[len(loc)-45:]
			}
			fmt.Printf("  %s %-46s %-9s %s\n", c(sevColor[f.Severity], fmt.Sprintf("%-8s", f.Severity)), loc, f.Algorithm, trunc(f.Message, 70))
		}
	}
	fmt.Println()
	fmt.Printf("  %s %d   %s %d   %s %d   %s %d   %s %d\n",
		c(sevColor[scan.Critical], " critical "), s.BySeverity["critical"], c(sevColor[scan.High], "high"), s.BySeverity["high"],
		c(sevColor[scan.Medium], "medium"), s.BySeverity["medium"], c(sevColor[scan.Low], "low"), s.BySeverity["low"],
		c(sevColor[scan.Info], "info"), s.BySeverity["info"])
	fmt.Printf("  quantum readiness %s   post-quantum key exchange %d/%d   need migration %d (%d in tests)\n",
		c("1", fmt.Sprintf("%d/100", s.ReadinessScore)), s.KeyExchangePQ, s.KeyExchangeTotal, s.Actionable, s.InTests)
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func listRules(args []string) {
	rs, err := scan.LoadRules(args...)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	langs := map[string]int{}
	for _, r := range rs.Rules {
		fmt.Printf("%-38s %-22s %-14s %s\n", r.ID, strings.Join(r.Languages, ","), r.Usage, r.Message)
		for _, l := range r.Languages {
			langs[l]++
		}
	}
	fmt.Printf("\n%d rules (plus built-in Go tls.Config checks, certificate/key parsing, SSH config and live TLS/SSH probes)\n", len(rs.Rules))
}
