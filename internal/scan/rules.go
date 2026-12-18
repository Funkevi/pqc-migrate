package scan

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

//go:embed rules/*.yaml
var builtinRules embed.FS

// Rule is a Semgrep-style detection rule.
//
//	rules:
//	  - id: java-keypairgen-classical
//	    languages: [java, kotlin]
//	    algorithm: $alg            # or a fixed name such as RSA
//	    usage: key-generation
//	    message: KeyPairGenerator for a quantum-vulnerable algorithm
//	    pattern-regex: 'KeyPairGenerator\.getInstance\(\s*"(?P<alg>RSA|EC|DSA|DH)"'
//	    pattern-not-regex: 'MLKEM'
//
// Regex rules may use the named groups (?P<alg>...) for the algorithm and
// (?P<bits>...) for the key size. For Go, "pattern-go: crypto/rsa.GenerateKey"
// matches through the AST, so import aliases are resolved.
type Rule struct {
	ID          string
	Languages   []string
	Message     string
	Severity    *Severity
	Algorithm   string
	Usage       Usage
	Patterns    []*regexp.Regexp
	NotPatterns []*regexp.Regexp
	// HybridContext marks matches in a file that also implements a
	// post-quantum scheme (e.g. X25519 next to ML-KEM). They are kept, at
	// Info severity, as "check whether this is the classical half of a hybrid".
	HybridContext []*regexp.Regexp
	GoSymbols     []string
	KeySizeArg    int // Go: index of the call argument that holds the key size, or -1
	Remediation   string
	Metadata      map[string]string
	File          string
}

func (r *Rule) inHybridFile(data []byte) bool {
	for _, re := range r.HybridContext {
		if re.Match(data) {
			return true
		}
	}
	return false
}

func (r *Rule) appliesTo(lang string) bool {
	for _, l := range r.Languages {
		if l == lang || l == "any" {
			return true
		}
	}
	return false
}

// RuleSet is a compiled collection of rules.
type RuleSet struct {
	Rules []*Rule
}

// LoadRules loads the built-in rules plus any .yaml/.yml files under extra
// (a file or directory).
func LoadRules(extra ...string) (*RuleSet, error) {
	rs := &RuleSet{}
	err := fs.WalkDir(builtinRules, "rules", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := builtinRules.ReadFile(p)
		if err != nil {
			return err
		}
		return rs.add("builtin:"+p, string(b))
	})
	if err != nil {
		return nil, err
	}
	for _, e := range extra {
		err := filepath.WalkDir(e, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if ext := strings.ToLower(filepath.Ext(p)); ext != ".yaml" && ext != ".yml" {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return rs.add(p, string(b))
		})
		if err != nil {
			return nil, err
		}
	}
	seen := map[string]string{}
	for _, r := range rs.Rules {
		if prev, dup := seen[r.ID]; dup {
			return nil, fmt.Errorf("rule id %q defined in both %s and %s", r.ID, prev, r.File)
		}
		seen[r.ID] = r.File
	}
	sort.Slice(rs.Rules, func(i, j int) bool { return rs.Rules[i].ID < rs.Rules[j].ID })
	return rs, nil
}

func (rs *RuleSet) add(file, src string) error {
	doc, err := parseYAML(src)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	top, ok := doc.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: top level must be a mapping with a 'rules' key", file)
	}
	list, ok := top["rules"].([]any)
	if !ok {
		return fmt.Errorf("%s: 'rules' must be a list", file)
	}
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: rule %d is not a mapping", file, i)
		}
		r, err := compileRule(m)
		if err != nil {
			return fmt.Errorf("%s: rule %d (%v): %w", file, i, m["id"], err)
		}
		r.File = file
		rs.Rules = append(rs.Rules, r)
	}
	return nil
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func strList(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func compileRule(m map[string]any) (*Rule, error) {
	r := &Rule{
		ID:          str(m["id"]),
		Message:     str(m["message"]),
		Algorithm:   str(m["algorithm"]),
		Usage:       Usage(str(m["usage"])),
		Remediation: str(m["remediation"]),
		KeySizeArg:  -1,
		Metadata:    map[string]string{},
	}
	if r.ID == "" || r.Message == "" {
		return nil, fmt.Errorf("id and message are required")
	}
	for _, l := range strList(m["languages"]) {
		r.Languages = append(r.Languages, strings.ToLower(l))
	}
	if len(r.Languages) == 0 {
		return nil, fmt.Errorf("languages is required")
	}
	if s := str(m["severity"]); s != "" {
		sev, err := ParseSeverity(s)
		if err != nil {
			return nil, err
		}
		r.Severity = &sev
	}
	if r.Usage == "" {
		r.Usage = KeyGeneration
	}
	pats := strList(m["pattern-regex"])
	pats = append(pats, strList(m["pattern-either"])...)
	for _, p := range pats {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("pattern %q: %w", p, err)
		}
		r.Patterns = append(r.Patterns, re)
	}
	for _, p := range strList(m["pattern-not-regex"]) {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("pattern-not-regex %q: %w", p, err)
		}
		r.NotPatterns = append(r.NotPatterns, re)
	}
	for _, p := range strList(m["hybrid-context-regex"]) {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("hybrid-context-regex %q: %w", p, err)
		}
		r.HybridContext = append(r.HybridContext, re)
	}
	r.GoSymbols = strList(m["pattern-go"])
	if s := str(m["key-size-arg"]); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil, fmt.Errorf("key-size-arg: %w", err)
		}
		r.KeySizeArg = n
	}
	if len(r.Patterns) == 0 && len(r.GoSymbols) == 0 {
		return nil, fmt.Errorf("needs pattern-regex, pattern-either or pattern-go")
	}
	if md, ok := m["metadata"].(map[string]any); ok {
		for k, v := range md {
			r.Metadata[k] = strings.Join(strList(v), ", ")
		}
	}
	return r, nil
}
