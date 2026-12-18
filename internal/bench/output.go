package bench

import (
	"fmt"
	"html"
	"io"
	"strings"
)

// Report bundles a benchmark run.
type Report struct {
	Generated string         `json:"generated"`
	GoVersion string         `json:"go_version"`
	CPU       string         `json:"cpu"`
	Iter      int            `json:"iterations"`
	TLS       []Result       `json:"tls"`
	Remote    []RemoteResult `json:"internet,omitempty"`
	PQHS      []Result       `json:"pqhs"`
	KEMs      []KEMResult    `json:"kems"`
}

func baseline(rs []Result, profile string) *Result {
	for i := range rs {
		if rs[i].Profile == profile && rs[i].Category == Classical {
			return &rs[i]
		}
	}
	return nil
}

func pct(v, base float64) string {
	if base == 0 {
		return ""
	}
	d := 100 * (v - base) / base
	if d > -0.5 && d < 0.5 {
		return "±0%"
	}
	return fmt.Sprintf("%+.0f%%", d)
}

// WriteMarkdown writes result tables.
func (r *Report) WriteMarkdown(w io.Writer) {
	p := func(f string, a ...any) { fmt.Fprintf(w, f, a...) }
	p("# pqbench results\n\n%s · %s · %s · %d handshakes per configuration\n\n", r.Generated, r.GoVersion, r.CPU, r.Iter)
	table := func(title string, rs []Result) {
		if len(rs) == 0 {
			return
		}
		p("## %s\n\n", title)
		profiles := []string{}
		seen := map[string]bool{}
		for _, x := range rs {
			if !seen[x.Profile] {
				seen[x.Profile] = true
				profiles = append(profiles, x.Profile)
			}
		}
		for _, prof := range profiles {
			b := baseline(rs, prof)
			p("### Network: %s\n\n", prof)
			p("| Configuration | Class | p50 ms | p95 ms | Δ p50 | C→S bytes | S→C bytes | Δ bytes | ClientHello (segs) | Server flight (segs) | RTT |\n")
			p("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
			for _, x := range rs {
				if x.Profile != prof {
					continue
				}
				dl, db := "", ""
				if b != nil {
					dl, db = pct(x.P50Ms, b.P50Ms), pct(float64(x.TotalBytes), float64(b.TotalBytes))
				}
				p("| %s | %s | %.2f | %.2f | %s | %d | %d | %s | %d (%d) | %d (%d) | %d |\n", x.Name, x.Category, x.P50Ms, x.P95Ms, dl,
					x.ClientSent, x.ServerSent, db, x.ClientHelloBytes, x.ClientHelloSegs, x.ServerFlightBytes, x.ServerFlightSegs, x.RoundTrips)
			}
			p("\n")
		}
	}
	table("TLS 1.3 (Go crypto/tls), loopback", r.TLS)
	if len(r.Remote) > 0 {
		p("## Real public servers (internet)\n\n| Server | TCP connect p50 ms | X25519 p50 ms | X25519MLKEM768 p50 ms | Δ | X25519 bytes | Hybrid bytes | ClientHello X25519 → hybrid | Chain |\n|---|---:|---:|---:|---:|---:|---:|---|---|\n")
		for _, x := range r.Remote {
			if x.Classical.N == 0 {
				p("| %s | | | | | | | | error: %s |\n", x.Host, x.Error)
				continue
			}
			hy, d, hb, ch := "not supported", "", "", ""
			if x.Supported {
				hy, d, hb = fmt.Sprintf("%.1f", x.Hybrid.P50Ms), pct(x.Hybrid.P50Ms, x.Classical.P50Ms), fmt.Sprint(x.Hybrid.TotalBytes)
				ch = fmt.Sprintf("%d B → %d B", x.Classical.ClientHelloBytes, x.Hybrid.ClientHelloBytes)
			}
			p("| %s | %.1f | %.1f | %s | %s | %d | %s | %s | %s |\n", x.Host, x.TCPms, x.Classical.P50Ms, hy, d, x.Classical.TotalBytes, hb, ch, strings.Join(x.Chain, " → "))
		}
		p("\n")
	}
	table("pqhs demo protocol", r.PQHS)
	if len(r.KEMs) > 0 {
		p("## KEM operations\n\n| Scheme | PQ | Hybrid | pk B | ct B | keygen µs | encaps µs | decaps µs | total µs |\n|---|---|---|---:|---:|---:|---:|---:|---:|\n")
		for _, k := range r.KEMs {
			p("| %s | %v | %v | %d | %d | %.1f | %.1f | %.1f | %.1f |\n", k.Scheme, k.PQ, k.Hybrid, k.PK, k.CT, k.KeygenUs, k.EncapsUs, k.DecapsUs, k.TotalUs)
		}
	}
}

// --- SVG charts ---

var catColor = map[Category][2]string{
	Classical: {"#94a3b8", "#64748b"},
	HybridKEX: {"#6ee7b7", "#10b981"},
	FullPQ:    {"#c4b5fd", "#8b5cf6"},
}

type seg struct {
	v     float64
	color string
	label string
}

type bar struct {
	label string
	segs  []seg
	note  string
}

func svgBars(w io.Writer, title, subtitle, unit string, bars []bar, legend [][2]string) {
	const left, right, rowH, top = 300, 150, 26, 74
	width := 1000
	height := top + rowH*len(bars) + 40
	maxV := 0.0
	for _, b := range bars {
		t := 0.0
		for _, s := range b.segs {
			t += s.v
		}
		maxV = max(maxV, t)
	}
	if maxV == 0 {
		maxV = 1
	}
	scale := float64(width-left-right) / maxV
	e := html.EscapeString
	fmt.Fprintf(w, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" font-family="Segoe UI, Helvetica, Arial, sans-serif">`, width, height, width, height)
	fmt.Fprintf(w, `<rect width="100%%" height="100%%" fill="#0f172a" rx="12"/>`)
	fmt.Fprintf(w, `<text x="24" y="34" fill="#f1f5f9" font-size="20" font-weight="700">%s</text>`, e(title))
	fmt.Fprintf(w, `<text x="24" y="56" fill="#94a3b8" font-size="13">%s</text>`, e(subtitle))
	lx := width - 24
	for i := len(legend) - 1; i >= 0; i-- {
		tw := 8*len(legend[i][1]) + 26
		lx -= tw
		fmt.Fprintf(w, `<rect x="%d" y="24" width="12" height="12" rx="2" fill="%s"/><text x="%d" y="35" fill="#cbd5e1" font-size="12">%s</text>`, lx, legend[i][0], lx+17, e(legend[i][1]))
	}
	for i, b := range bars {
		y := top + i*rowH
		fmt.Fprintf(w, `<text x="%d" y="%d" fill="#e2e8f0" font-size="13" text-anchor="end">%s</text>`, left-12, y+15, e(b.label))
		x := float64(left)
		total := 0.0
		for _, s := range b.segs {
			wd := s.v * scale
			fmt.Fprintf(w, `<rect x="%.1f" y="%d" width="%.1f" height="18" fill="%s"><title>%s</title></rect>`, x, y+2, max(wd, 0.5), s.color, e(s.label))
			x += wd
			total += s.v
		}
		val := fmt.Sprintf("%s %s", fmtNum(total), unit)
		if b.note != "" {
			val += "  " + b.note
		}
		fmt.Fprintf(w, `<text x="%.1f" y="%d" fill="#cbd5e1" font-size="12">%s</text>`, x+8, y+15, e(val))
	}
	fmt.Fprint(w, `</svg>`)
}

func fmtNum(v float64) string {
	switch {
	case v >= 100:
		return fmt.Sprintf("%.0f", v)
	case v >= 10:
		return fmt.Sprintf("%.1f", v)
	}
	return fmt.Sprintf("%.2f", v)
}

// BytesChart: handshake bytes per TLS configuration, split by direction.
func (r *Report) BytesChart(w io.Writer) {
	var bars []bar
	var base *Result
	for i, x := range r.TLS {
		if x.Profile != r.TLS[0].Profile {
			continue
		}
		if base == nil && x.Category == Classical {
			base = &r.TLS[i]
		}
		c := catColor[x.Category]
		note := ""
		if base != nil && &r.TLS[i] != base {
			note = pct(float64(x.TotalBytes), float64(base.TotalBytes))
		}
		bars = append(bars, bar{label: x.Name, note: note, segs: []seg{
			{float64(x.ClientSent), c[0], fmt.Sprintf("client→server %d B", x.ClientSent)},
			{float64(x.ServerSent), c[1], fmt.Sprintf("server→client %d B", x.ServerSent)},
		}})
	}
	svgBars(w, "TLS 1.3 handshake size", "Bytes on the wire per full handshake (light = client→server, dark = server→client; leaf + intermediate certificate)", "B", bars,
		[][2]string{{catColor[Classical][1], "classical"}, {catColor[HybridKEX][1], "hybrid KEX"}, {catColor[FullPQ][1], "full PQ"}})
}

// LatencyChart: loopback p50 handshake latency per configuration (CPU cost
// of the handshake including chain verification, no network delay).
func (r *Report) LatencyChart(w io.Writer) {
	var bars []bar
	var base float64
	for _, x := range r.TLS {
		if base == 0 && x.Category == Classical {
			base = x.P50Ms
		}
		note := ""
		if x.Category != Classical || base != x.P50Ms {
			note = pct(x.P50Ms, base)
		}
		bars = append(bars, bar{label: x.Name, note: note, segs: []seg{{x.P50Ms, catColor[x.Category][1], fmt.Sprintf("p50 %.2f ms", x.P50Ms)}}})
	}
	svgBars(w, "TLS 1.3 handshake latency, loopback (p50)", fmt.Sprintf("Full handshake incl. chain verification, %d handshakes each, %s", r.Iter, r.CPU), "ms", bars,
		[][2]string{{catColor[Classical][1], "classical"}, {catColor[HybridKEX][1], "hybrid KEX"}, {catColor[FullPQ][1], "full PQ"}})
}

// RemoteChart: real public servers, classical vs hybrid, p50 handshake time.
func (r *Report) RemoteChart(w io.Writer) {
	var bars []bar
	n := 0
	for _, rr := range r.Remote {
		if rr.Classical.N == 0 {
			continue
		}
		n = rr.Classical.N
		bars = append(bars, bar{label: rr.Host + " · X25519", note: fmt.Sprintf("(%d B)", rr.Classical.TotalBytes),
			segs: []seg{{rr.Classical.P50Ms, catColor[Classical][1], "X25519"}}})
		if rr.Supported {
			bars = append(bars, bar{label: rr.Host + " · X25519MLKEM768", note: fmt.Sprintf("%s (%d B)", pct(rr.Hybrid.P50Ms, rr.Classical.P50Ms), rr.Hybrid.TotalBytes),
				segs: []seg{{rr.Hybrid.P50Ms, catColor[HybridKEX][1], "X25519MLKEM768"}}})
		} else {
			bars = append(bars, bar{label: rr.Host + " · X25519MLKEM768", note: "not supported by server", segs: []seg{{0, catColor[HybridKEX][1], "unsupported"}}})
		}
	}
	svgBars(w, "Real servers: classical vs hybrid key exchange", fmt.Sprintf("TLS 1.3 handshake p50 over the public internet, %d interleaved handshakes per group, measured %s", n, r.Generated), "ms", bars,
		[][2]string{{catColor[Classical][1], "X25519"}, {catColor[HybridKEX][1], "X25519MLKEM768"}})
}

// KEMChart: CPU cost of a full KEM exchange (keygen + encaps + decaps).
func (r *Report) KEMChart(w io.Writer) {
	var bars []bar
	for _, k := range r.KEMs {
		cat := Classical
		if k.Hybrid {
			cat = HybridKEX
		} else if k.PQ {
			cat = FullPQ
		}
		c := catColor[cat]
		bars = append(bars, bar{label: k.Scheme, note: fmt.Sprintf("· %d B on wire", k.WireBytes), segs: []seg{
			{k.KeygenUs, c[0], fmt.Sprintf("keygen %.1f µs", k.KeygenUs)},
			{k.EncapsUs, c[1], fmt.Sprintf("encaps %.1f µs", k.EncapsUs)},
			{k.DecapsUs, c[0], fmt.Sprintf("decaps %.1f µs", k.DecapsUs)},
		}})
	}
	svgBars(w, "KEM CPU cost", "keygen + encapsulate + decapsulate, one core (segments in that order)", "µs", bars,
		[][2]string{{catColor[Classical][1], "classical"}, {catColor[HybridKEX][1], "hybrid"}, {catColor[FullPQ][1], "pure PQ"}})
}

// Names returns the configuration names in r.TLS for one profile.
func (r *Report) Names() []string {
	var out []string
	for _, x := range r.TLS {
		if len(r.TLS) > 0 && x.Profile == r.TLS[0].Profile {
			out = append(out, x.Name)
		}
	}
	return out
}
