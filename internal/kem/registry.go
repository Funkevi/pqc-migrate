package kem

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// The registry maps names and IDs to schemes. Applications pick schemes by
// name from configuration (see ParseList), so the set of algorithms in use
// can change without touching code: the crypto-agility property.

var (
	mu      sync.RWMutex
	byName  = map[string]Scheme{}
	byID    = map[uint16]Scheme{}
	aliases = map[string]string{}
)

func norm(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.NewReplacer("-", "", "_", "", " ", "", "+", "").Replace(s)
}

// Register adds a scheme. It panics on a duplicate name or ID, because that
// is always a programming error.
func Register(s Scheme, extraAliases ...string) {
	mu.Lock()
	defer mu.Unlock()
	n := norm(s.Name())
	if _, dup := byName[n]; dup {
		panic("kem: duplicate scheme name " + s.Name())
	}
	if _, dup := byID[s.ID()]; dup {
		panic(fmt.Sprintf("kem: duplicate scheme id 0x%04x", s.ID()))
	}
	byName[n] = s
	byID[s.ID()] = s
	for _, a := range extraAliases {
		aliases[norm(a)] = n
	}
}

// ByName finds a scheme by name or alias, ignoring case, dashes and spaces.
func ByName(name string) (Scheme, error) {
	mu.RLock()
	defer mu.RUnlock()
	n := norm(name)
	if a, ok := aliases[n]; ok {
		n = a
	}
	if s, ok := byName[n]; ok {
		return s, nil
	}
	return nil, fmt.Errorf("%w %q (known: %s)", ErrUnknownScheme, name, strings.Join(namesLocked(), ", "))
}

// ByID finds a scheme by its 16-bit code point.
func ByID(id uint16) (Scheme, bool) {
	mu.RLock()
	defer mu.RUnlock()
	s, ok := byID[id]
	return s, ok
}

// All returns every registered scheme, sorted by name.
func All() []Scheme {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Scheme, 0, len(byName))
	for _, s := range byName {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// Names returns every registered scheme name, sorted.
func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	return namesLocked()
}

func namesLocked() []string {
	out := make([]string, 0, len(byName))
	for _, s := range byName {
		out = append(out, s.Name())
	}
	sort.Strings(out)
	return out
}

// ParseList turns "X25519MLKEM768, x25519" into schemes, keeping the order
// (which is a preference order) and rejecting duplicates.
func ParseList(list string) ([]Scheme, error) {
	var out []Scheme
	seen := map[uint16]bool{}
	for _, part := range strings.Split(list, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		s, err := ByName(part)
		if err != nil {
			return nil, err
		}
		if seen[s.ID()] {
			return nil, fmt.Errorf("kem: %s listed twice", s.Name())
		}
		seen[s.ID()] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("kem: empty scheme list")
	}
	return out, nil
}

func init() {
	Register(X25519, "curve25519", "x25519")
	Register(P256, "secp256r1", "prime256v1", "p-256")
	Register(P384, "secp384r1", "p-384")
	Register(MLKEM768, "mlkem768", "kyber768")
	Register(MLKEM1024, "mlkem1024", "kyber1024")
	Register(X25519MLKEM768, "x25519+mlkem768", "hybrid")
	Register(SecP256r1MLKEM768, "p256mlkem768")
	Register(SecP384r1MLKEM1024, "p384mlkem1024")
	Register(X25519MLKEM768SHA3, "xwing", "x-wing")
}
