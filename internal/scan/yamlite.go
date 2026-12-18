package scan

import (
	"fmt"
	"strconv"
	"strings"
)

// yamlite parses the subset of YAML used by rule files, so the tool has no
// third-party dependencies:
//
//   - block mappings and block sequences (including "- key: value" items)
//   - flow sequences of scalars: [go, python, 'c']
//   - plain, 'single-quoted' ('' escapes a quote) and "double-quoted" scalars
//   - # comments
//
// Anchors, multi-line scalars, flow mappings and multiple documents are not
// supported and produce an error or a literal string.

type yline struct {
	indent int
	text   string
	num    int
}

func parseYAML(src string) (any, error) {
	var lines []yline
	for i, raw := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(strings.TrimLeft(raw, " "), "\t") {
			return nil, fmt.Errorf("line %d: tabs are not allowed for indentation", i+1)
		}
		body := stripComment(raw)
		trimmed := strings.TrimLeft(body, " ")
		if strings.TrimSpace(trimmed) == "" || trimmed == "---" {
			continue
		}
		lines = append(lines, yline{indent: len(body) - len(trimmed), text: strings.TrimRight(trimmed, " "), num: i + 1})
	}
	if len(lines) == 0 {
		return nil, nil
	}
	p := &yparser{lines: lines}
	v, err := p.block(lines[0].indent)
	if err != nil {
		return nil, err
	}
	if p.i < len(p.lines) {
		return nil, fmt.Errorf("line %d: unexpected indentation", p.lines[p.i].num)
	}
	return v, nil
}

// stripComment removes a trailing "# ..." that is outside quotes.
func stripComment(s string) string {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == q {
				if q == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				q = 0
			} else if q == '"' && c == '\\' {
				i++
			}
		case c == '\'' || c == '"':
			// Quotes only open a string at the start of a scalar.
			if i == 0 || strings.ContainsRune(" [,:-", rune(s[i-1])) {
				q = c
			}
		case c == '#' && (i == 0 || s[i-1] == ' '):
			return s[:i]
		}
	}
	return s
}

type yparser struct {
	lines []yline
	i     int
}

func isMapEntry(t string) bool { _, _, ok := splitKey(t); return ok }

func isSeqItem(t string) bool { return t == "-" || strings.HasPrefix(t, "- ") }

func (p *yparser) block(indent int) (any, error) {
	if p.i >= len(p.lines) {
		return nil, nil
	}
	if isSeqItem(p.lines[p.i].text) {
		return p.seq(indent)
	}
	return p.mapping(indent)
}

func (p *yparser) seq(indent int) (any, error) {
	var out []any
	for p.i < len(p.lines) && p.lines[p.i].indent == indent && isSeqItem(p.lines[p.i].text) {
		ln := p.lines[p.i]
		rest := strings.TrimLeft(strings.TrimPrefix(ln.text, "-"), " ")
		switch {
		case rest == "":
			p.i++
			if p.i < len(p.lines) && p.lines[p.i].indent > indent {
				v, err := p.block(p.lines[p.i].indent)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			} else {
				out = append(out, nil)
			}
		case isMapEntry(rest):
			// "- key: value" starts a mapping indented to where "key" sits.
			newIndent := indent + (len(ln.text) - len(rest))
			p.lines[p.i] = yline{indent: newIndent, text: rest, num: ln.num}
			v, err := p.mapping(newIndent)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		default:
			v, err := scalarOrFlow(rest, ln.num)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			p.i++
		}
	}
	return out, nil
}

// splitKey splits "key: value" / "key:" into key and rest. ok is false
// when t is not a mapping entry.
func splitKey(t string) (key, rest string, ok bool) {
	var q byte
	for i := 0; i < len(t); i++ {
		c := t[i]
		if q != 0 {
			if c == q {
				q = 0
			}
			continue
		}
		if (c == '\'' || c == '"') && i == 0 {
			q = c
			continue
		}
		if c == ':' && (i+1 == len(t) || t[i+1] == ' ') {
			k := strings.TrimSpace(t[:i])
			if uq, err := unquote(k); err == nil {
				k = uq
			}
			if k == "" || strings.ContainsAny(k[:1], "[{") {
				return "", "", false
			}
			return k, strings.TrimSpace(t[i+1:]), true
		}
	}
	return "", "", false
}

func (p *yparser) mapping(indent int) (any, error) {
	out := map[string]any{}
	for p.i < len(p.lines) && p.lines[p.i].indent == indent && !isSeqItem(p.lines[p.i].text) {
		ln := p.lines[p.i]
		key, rest, ok := splitKey(ln.text)
		if !ok {
			return nil, fmt.Errorf("line %d: expected \"key: value\", got %q", ln.num, ln.text)
		}
		p.i++
		if rest != "" {
			v, err := scalarOrFlow(rest, ln.num)
			if err != nil {
				return nil, err
			}
			out[key] = v
			continue
		}
		if p.i < len(p.lines) {
			next := p.lines[p.i]
			if next.indent > indent || (next.indent == indent && isSeqItem(next.text)) {
				v, err := p.block(next.indent)
				if err != nil {
					return nil, err
				}
				out[key] = v
				continue
			}
		}
		out[key] = nil
	}
	if p.i < len(p.lines) && p.lines[p.i].indent > indent {
		return nil, fmt.Errorf("line %d: unexpected indentation", p.lines[p.i].num)
	}
	return out, nil
}

func scalarOrFlow(s string, line int) (any, error) {
	if strings.HasPrefix(s, "[") {
		if !strings.HasSuffix(s, "]") {
			return nil, fmt.Errorf("line %d: unterminated flow sequence", line)
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		var out []any
		if inner == "" {
			return out, nil
		}
		for _, part := range splitFlow(inner) {
			v, err := unquote(strings.TrimSpace(part))
			if err != nil {
				return nil, fmt.Errorf("line %d: %v", line, err)
			}
			out = append(out, v)
		}
		return out, nil
	}
	v, err := unquote(s)
	if err != nil {
		return nil, fmt.Errorf("line %d: %v", line, err)
	}
	return v, nil
}

func splitFlow(s string) []string {
	var parts []string
	var q byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if q != 0 {
			if c == q {
				q = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			q = c
		case ',':
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

func unquote(s string) (string, error) {
	if len(s) >= 2 && s[0] == '\'' {
		if s[len(s)-1] != '\'' {
			return "", fmt.Errorf("unterminated string %s", s)
		}
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	if len(s) >= 2 && s[0] == '"' {
		return strconv.Unquote(s)
	}
	if s == "'" || s == `"` {
		return "", fmt.Errorf("unterminated string %s", s)
	}
	return s, nil
}
