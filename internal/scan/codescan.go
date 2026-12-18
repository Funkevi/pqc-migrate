package scan

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CodeOptions configures a file-system scan.
type CodeOptions struct {
	Rules       *RuleSet
	MaxFileSize int64    // bytes; larger files are skipped (default 2 MiB)
	Workers     int      // default: number of CPUs
	ExcludeDirs []string // extra directory names to skip
	SkipTests   bool     // drop findings in test code instead of downgrading them
}

// Stats describes the work a scan did.
type Stats struct {
	Files      int            `json:"files"`
	Lines      int            `json:"lines"`
	Bytes      int64          `json:"bytes"`
	Skipped    int            `json:"skipped"`
	ByLanguage map[string]int `json:"by_language"`
	Duration   time.Duration  `json:"duration_ns"`
}

var defaultSkipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true,
	"target": true, "dist": true, "build": true, "__pycache__": true, ".venv": true,
	"venv": true, ".tox": true, ".gradle": true, ".idea": true, ".vscode": true,
	"bower_components": true, ".next": true, ".terraform": true,
}

var extLanguage = map[string]string{
	".go": "go", ".py": "python", ".pyw": "python",
	".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".groovy": "java",
	".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
	".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
	".rs": "rust",
	".c":  "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp", ".m": "c", ".mm": "cpp",
	".cs": "csharp", ".php": "php", ".rb": "ruby", ".swift": "swift", ".dart": "dart",
	".yaml": "config", ".yml": "config", ".json": "config", ".toml": "config", ".ini": "config",
	".conf": "config", ".cnf": "config", ".cfg": "config", ".properties": "config", ".tf": "config",
	".hcl": "config", ".env": "config", ".xml": "config", ".mod": "config", ".nginx": "config",
	".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "shell", ".bat": "shell", ".cmd": "shell",
}

var nameLanguage = map[string]string{
	"dockerfile": "config", "sshd_config": "config", "ssh_config": "config", "nginx.conf": "config",
	"openssl.cnf": "config", "go.mod": "config", "makefile": "config",
}

// DetectLanguage returns the rule language for a path, or "".
func DetectLanguage(path string) string {
	base := strings.ToLower(filepath.Base(path))
	if l, ok := nameLanguage[base]; ok {
		return l
	}
	return extLanguage[strings.ToLower(filepath.Ext(path))]
}

var testPathRE = regexp.MustCompile(`(?i)(^|/)(tests?|testdata|testing|__tests__|spec|specs|fixtures?|mocks?|testutils?|test-?vectors?|vectors|custom-vectors|[a-z_]*_vectors|PKITS_data|kat)(/|$)|_test\.go$|(^|/)test_[^/]*\.py$|_test\.py$|\.(test|spec)\.[jt]sx?$|(^|/)src/test/|Tests?\.(java|kt|cs)$`)

// IsTestPath reports whether a slash-separated path looks like test code.
func IsTestPath(p string) bool { return testPathRE.MatchString(p) }

var keyMaterialExt = map[string]bool{
	".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true, ".pub": true,
	".csr": true, ".p7b": true, ".cert": true,
}

// ScanPath walks root and runs the code rules and the key/certificate
// scanner over every file.
func ScanPath(root string, opt CodeOptions) ([]Finding, Stats, error) {
	start := time.Now()
	if opt.MaxFileSize == 0 {
		opt.MaxFileSize = 2 << 20
	}
	if opt.Workers <= 0 {
		opt.Workers = runtime.NumCPU()
	}
	skip := map[string]bool{}
	for k := range defaultSkipDirs {
		skip[k] = true
	}
	for _, d := range opt.ExcludeDirs {
		skip[d] = true
	}

	info, err := os.Stat(root)
	if err != nil {
		return nil, Stats{}, err
	}
	var paths []string
	if !info.IsDir() {
		paths = []string{root}
	} else {
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable entries are skipped, not fatal
			}
			if d.IsDir() {
				if p != root && skip[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() {
				paths = append(paths, p)
			}
			return nil
		})
		if err != nil {
			return nil, Stats{}, err
		}
	}

	type result struct {
		fs      []Finding
		lang    string
		lines   int
		size    int64
		skipped bool
	}
	jobs := make(chan string)
	results := make(chan result)
	var wg sync.WaitGroup
	for range opt.Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				rel := p
				if info.IsDir() {
					if r, err := filepath.Rel(root, p); err == nil {
						rel = r
					}
				} else {
					rel = filepath.Base(p)
				}
				rel = filepath.ToSlash(rel)
				fs, lang, lines, size, ok := scanFile(p, rel, opt)
				results <- result{fs, lang, lines, size, !ok}
			}
		}()
	}
	go func() {
		for _, p := range paths {
			jobs <- p
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	st := Stats{ByLanguage: map[string]int{}}
	var all []Finding
	for r := range results {
		if r.skipped {
			st.Skipped++
			continue
		}
		st.Files++
		st.Lines += r.lines
		st.Bytes += r.size
		if r.lang != "" {
			st.ByLanguage[r.lang]++
		}
		all = append(all, r.fs...)
	}
	all = Dedup(all)
	SortFindings(all)
	st.Duration = time.Since(start)
	return all, st, nil
}

func scanFile(path, rel string, opt CodeOptions) (out []Finding, lang string, lines int, size int64, ok bool) {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() > opt.MaxFileSize || fi.Size() == 0 {
		return nil, "", 0, 0, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", 0, 0, false
	}
	ext := strings.ToLower(filepath.Ext(path))
	binary := bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0
	if binary && !keyMaterialExt[ext] {
		return nil, "", 0, 0, false
	}
	inTest := IsTestPath(rel)
	lang = DetectLanguage(path)
	lines = bytes.Count(data, []byte{'\n'}) + 1

	if !binary && lang != "" && opt.Rules != nil {
		if lang == "go" {
			out = append(out, scanGo(rel, data, opt.Rules)...)
		}
		out = append(out, scanRegex(rel, lang, data, opt.Rules)...)
	}
	if !binary && IsSSHConfig(rel) {
		out = append(out, ScanSSHConfig(rel, data)...)
	}
	if keyMaterialExt[ext] || looksLikeKeyMaterial(data) {
		out = append(out, ScanKeyMaterial(rel, data)...)
	}
	kept := out[:0]
	for i := range out {
		out[i].InTest = inTest
		if inTest && opt.SkipTests {
			continue
		}
		Assess(&out[i])
		if out[i].hybridContext {
			out[i].Severity = Info
			out[i].Message += " (file also implements a post-quantum scheme: confirm this is the classical half of a hybrid)"
		}
		kept = append(kept, out[i])
	}
	return kept, lang, lines, int64(len(data)), true
}

var commentPrefixes = map[string][]string{
	"python": {"#"}, "ruby": {"#"}, "config": {"#", ";", "//"}, "shell": {"#", "REM ", "::"},
	"default": {"//", "/*", "*", "#"},
}

func isCommentLine(lang, line string) bool {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "//go:") {
		return false // Go compiler directive, e.g. //go:debug tlsmlkem=0
	}
	prefixes, ok := commentPrefixes[lang]
	if !ok {
		prefixes = commentPrefixes["default"]
		if lang == "rust" || lang == "go" || lang == "java" || lang == "kotlin" || lang == "csharp" || lang == "javascript" || lang == "typescript" || lang == "swift" || lang == "dart" || lang == "scala" {
			prefixes = []string{"//", "/*", "* ", "*/"}
			if t == "*" {
				return true
			}
		}
	}
	for _, p := range prefixes {
		if strings.HasPrefix(t, p) {
			// "#include" / "#define" are code in C, not comments.
			if p == "#" && (lang == "c" || lang == "cpp") {
				return false
			}
			return true
		}
	}
	return false
}

// lineIndex maps byte offsets to 1-based line numbers.
type lineIndex []int

func newLineIndex(data []byte) lineIndex {
	idx := lineIndex{0}
	for i, b := range data {
		if b == '\n' {
			idx = append(idx, i+1)
		}
	}
	return idx
}

func (li lineIndex) line(off int) int { return sort.SearchInts(li, off+1) }

func (li lineIndex) text(data []byte, line int) string {
	start := li[line-1]
	end := len(data)
	if line < len(li) {
		end = li[line] - 1
	}
	return strings.TrimRight(string(data[start:end]), "\r")
}

func suppressed(data []byte, li lineIndex, line int) bool {
	if strings.Contains(li.text(data, line), "pqscan:ignore") {
		return true
	}
	return line > 1 && strings.Contains(li.text(data, line-1), "pqscan:ignore-next-line")
}

func scanRegex(rel, lang string, data []byte, rs *RuleSet) []Finding {
	var out []Finding
	var li lineIndex
	src := string(data)
	for _, r := range rs.Rules {
		if len(r.Patterns) == 0 || !r.appliesTo(lang) {
			continue
		}
		for _, re := range r.Patterns {
			for _, m := range re.FindAllStringSubmatchIndex(src, -1) {
				if li == nil {
					li = newLineIndex(data)
				}
				line := li.line(m[0])
				text := li.text(data, line)
				if isCommentLine(lang, text) || suppressed(data, li, line) {
					continue
				}
				excluded := false
				for _, np := range r.NotPatterns {
					if np.MatchString(text) || np.MatchString(src[m[0]:m[1]]) {
						excluded = true
						break
					}
				}
				if excluded {
					continue
				}
				f := Finding{
					RuleID: r.ID, Source: SourceCode, Target: rel, Line: line,
					Column: m[0] - li[line-1] + 1, Language: lang,
					Algorithm: r.Algorithm, Usage: r.Usage, Message: r.Message,
					Evidence: strings.TrimSpace(text), Remediation: r.Remediation,
				}
				for gi, name := range re.SubexpNames() {
					if name == "" || m[2*gi] < 0 {
						continue
					}
					val := src[m[2*gi]:m[2*gi+1]]
					switch name {
					case "alg":
						if f.Algorithm == "" || f.Algorithm == "$alg" {
							f.Algorithm = val
						}
					case "bits":
						f.KeySize, _ = strconv.Atoi(val)
					}
				}
				if f.Algorithm == "$alg" {
					f.Algorithm = ""
				}
				if r.Severity != nil {
					f.Severity, f.fixedSeverity = *r.Severity, true
				}
				f.hybridContext = r.inHybridFile(data)
				if len(f.Evidence) > 200 {
					f.Evidence = f.Evidence[:200] + "…"
				}
				out = append(out, f)
			}
		}
	}
	return out
}
