package scan

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"
)

// Go files are scanned through the AST instead of regexes: import aliases
// are resolved (so `import r "crypto/rsa"; r.GenerateKey(...)` is found),
// comments and strings never match, and TLS configuration can be checked
// structurally.

var pqCurveIDs = map[string]bool{
	"X25519MLKEM768": true, "SecP256r1MLKEM768": true, "SecP384r1MLKEM1024": true,
	"MLKEM768": true, "MLKEM1024": true,
}

var classicalCurveIDs = map[string]string{
	"X25519": "X25519", "CurveP256": "EC", "CurveP384": "EC", "CurveP521": "EC",
}

func importName(p string) string {
	base := path.Base(p)
	// gopkg.in/yaml.v3 -> yaml ; example.com/foo/v2 -> foo
	if i := strings.Index(base, ".v"); i > 0 {
		base = base[:i]
	}
	if len(base) >= 2 && base[0] == 'v' && base[1] >= '0' && base[1] <= '9' {
		base = path.Base(path.Dir(p))
	}
	return strings.ReplaceAll(base, "-", "_")
}

func matchSymbol(pattern, sym string) bool {
	if strings.HasSuffix(pattern, ".*") {
		return strings.HasPrefix(sym, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == sym
}

func scanGo(rel string, data []byte, rs *RuleSet) []Finding {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, data, parser.SkipObjectResolution)
	if err != nil {
		return nil // not valid Go (e.g. a template); nothing reliable to report
	}
	imports := map[string]string{}
	for _, imp := range file.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		name := importName(p)
		if imp.Name != nil {
			if imp.Name.Name == "_" || imp.Name.Name == "." {
				continue
			}
			name = imp.Name.Name
		}
		imports[name] = p
		// Paths like "github.com/dgrijalva/jwt-go" or "github.com/go-redis/redis"
		// usually declare the package as the part before/after the dash.
		if imp.Name == nil && strings.Contains(path.Base(p), "-") {
			for _, part := range strings.Split(path.Base(p), "-") {
				if _, taken := imports[part]; !taken && part != "go" {
					imports[part] = p
				}
			}
		}
	}
	var goRules []*Rule
	for _, r := range rs.Rules {
		if len(r.GoSymbols) > 0 && r.appliesTo("go") {
			goRules = append(goRules, r)
		}
	}

	li := newLineIndex(data)
	var out []Finding
	add := func(pos token.Pos, f Finding) {
		p := fset.Position(pos)
		if suppressed(data, li, p.Line) {
			return
		}
		f.Source, f.Target, f.Line, f.Column, f.Language = SourceCode, rel, p.Line, p.Column, "go"
		f.Evidence = strings.TrimSpace(li.text(data, p.Line))
		if len(f.Evidence) > 200 {
			f.Evidence = f.Evidence[:200] + "…"
		}
		out = append(out, f)
	}
	symbolOf := func(e ast.Expr) (string, bool) {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			return "", false
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return "", false
		}
		p, ok := imports[id.Name]
		if !ok {
			return "", false
		}
		return p + "." + sel.Sel.Name, true
	}

	calls := map[*ast.SelectorExpr]*ast.CallExpr{}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				calls[sel] = x
			}
		case *ast.SelectorExpr:
			sym, ok := symbolOf(x)
			if !ok {
				return true
			}
			for _, r := range goRules {
				for _, pat := range r.GoSymbols {
					if !matchSymbol(pat, sym) {
						continue
					}
					f := Finding{RuleID: r.ID, Algorithm: r.Algorithm, Usage: r.Usage,
						Message: r.Message, Remediation: r.Remediation,
						Details: map[string]string{"symbol": sym}}
					if r.Severity != nil {
						f.Severity, f.fixedSeverity = *r.Severity, true
					}
					f.hybridContext = r.inHybridFile(data)
					if call := calls[x]; call != nil && r.KeySizeArg >= 0 && r.KeySizeArg < len(call.Args) {
						if lit, ok := call.Args[r.KeySizeArg].(*ast.BasicLit); ok && lit.Kind == token.INT {
							f.KeySize, _ = strconv.Atoi(lit.Value)
						}
					}
					add(x.Pos(), f)
					break
				}
			}
		case *ast.CompositeLit:
			checkTLSLiteral(x, symbolOf, add)
		}
		return true
	})
	return out
}

// checkTLSLiteral flags tls.Config settings that switch post-quantum key
// exchange off, and []tls.CurveID lists without a hybrid group.
func checkTLSLiteral(lit *ast.CompositeLit, symbolOf func(ast.Expr) (string, bool), add func(token.Pos, Finding)) {
	if arr, ok := lit.Type.(*ast.ArrayType); ok {
		if sym, ok := symbolOf(arr.Elt); ok && sym == "crypto/tls.CurveID" {
			checkCurveList(lit, symbolOf, add)
		}
		return
	}
	sym, ok := symbolOf(lit.Type)
	if !ok || sym != "crypto/tls.Config" {
		return
	}
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch key.Name {
		case "MaxVersion":
			if v, ok := symbolOf(kv.Value); ok {
				switch v {
				case "crypto/tls.VersionTLS12", "crypto/tls.VersionTLS11", "crypto/tls.VersionTLS10", "crypto/tls.VersionSSL30":
					add(kv.Pos(), Finding{RuleID: "go-tls-max-version-below-13", Algorithm: "ECDH",
						Usage: Protocol, Severity: High,
						Message:     "tls.Config caps the protocol below TLS 1.3, so hybrid post-quantum key exchange can never be negotiated",
						Remediation: "Remove MaxVersion or set it to tls.VersionTLS13. Go 1.24+ negotiates X25519MLKEM768 by default on TLS 1.3."})
				}
			}
		case "CipherSuites":
			if cl, ok := kv.Value.(*ast.CompositeLit); ok {
				for _, e := range cl.Elts {
					if v, ok := symbolOf(e); ok && strings.HasPrefix(v, "crypto/tls.TLS_RSA_WITH_") {
						add(e.Pos(), Finding{RuleID: "go-tls-rsa-key-exchange", Algorithm: "RSA",
							Usage: KeyExchange, Severity: Critical,
							Message:     "RSA key-transport cipher suite: no forward secrecy, and every recorded session falls to one broken RSA key",
							Remediation: "Remove TLS_RSA_* suites; use TLS 1.3 with X25519MLKEM768."})
						break
					}
				}
			}
		}
	}
}

func checkCurveList(cl *ast.CompositeLit, symbolOf func(ast.Expr) (string, bool), add func(token.Pos, Finding)) {
	var classical []string
	for _, e := range cl.Elts {
		v, ok := symbolOf(e)
		if !ok {
			return // non-constant element: can't judge
		}
		name := strings.TrimPrefix(v, "crypto/tls.")
		if pqCurveIDs[name] {
			return
		}
		if _, ok := classicalCurveIDs[name]; ok {
			classical = append(classical, name)
		}
	}
	if len(classical) == 0 {
		return
	}
	add(cl.Pos(), Finding{RuleID: "go-tls-classical-curve-preferences", Algorithm: "ECDH",
		Usage: KeyExchange, Severity: High,
		Message: "Explicit CurvePreferences lists only classical groups (" + strings.Join(classical, ", ") +
			"), which turns off Go's default X25519MLKEM768 hybrid key exchange",
		Remediation: "Put tls.X25519MLKEM768 first in CurvePreferences, or delete the field to get Go's post-quantum defaults.",
		Details:     map[string]string{"groups": strings.Join(classical, ",")}})
}
