package dotenv

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Ref points at a value in the vault. Its source form is the key, optionally
// prefixed with @global/ or @env:<name>/:
//
//	DATABASE_URL           this project, current environment
//	@global/GITHUB_TOKEN   your global values (`cloak globals`)
//	@env:staging/API_URL   this project, another environment
//
// Values from other projects aren't referenced by path, so a project never
// depends on another one existing; link them in `cloak manage` instead.
//
// In templates (`cloak inject`) the same path is prefixed with cloak://.
// The v0.1 form cloak://KEY?env=name is still accepted there.
type Ref struct {
	Global bool
	Env    string // "" means the current environment
	Key    string

	LegacyEnv bool // the deprecated ?env= form was used
}

// ErrProjectRef explains why @project/ paths are rejected
var ErrProjectRef = errors.New("references to other projects aren't supported; use @global/KEY, or link the value in `cloak manage` by entering @@")

var envSegRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// RefPattern finds cloak:// references inside arbitrary text (for `cloak inject`)
var RefPattern = regexp.MustCompile(`cloak://(?:@(?:env:)?[A-Za-z0-9][A-Za-z0-9_-]*/)?[A-Za-z_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?(?:\?env=[a-z0-9][a-z0-9_-]*)?`)

// IsRef reports whether a value is a cloak:// reference
func IsRef(v string) bool { return strings.HasPrefix(strings.TrimSpace(v), RefScheme) }

// ParseRef parses a cloak:// reference
func ParseRef(v string) (Ref, error) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, RefScheme) {
		return Ref{}, fmt.Errorf("not a cloak reference: %q", v)
	}
	rest := v[len(RefScheme):]
	legacyEnv := ""
	if i := strings.Index(rest, "?"); i >= 0 {
		q := rest[i+1:]
		rest = rest[:i]
		if !strings.HasPrefix(q, "env=") || len(q) == 4 {
			return Ref{}, fmt.Errorf("invalid reference %q: use cloak://@env:<name>/KEY", v)
		}
		legacyEnv = q[4:]
	}
	r, err := ParseSource(rest)
	if err != nil {
		return Ref{}, fmt.Errorf("invalid reference %q: %w", v, err)
	}
	if legacyEnv != "" {
		if r.Env != "" || r.Global {
			return Ref{}, fmt.Errorf("invalid reference %q: ?env= can't be combined with @env: or @global", v)
		}
		if !envSegRe.MatchString(legacyEnv) {
			return Ref{}, fmt.Errorf("invalid reference %q: bad environment %q", v, legacyEnv)
		}
		r.Env, r.LegacyEnv = legacyEnv, true
	}
	return r, nil
}

// ParseSource parses a source path such as "@env:staging/API_URL"
func ParseSource(s string) (Ref, error) {
	s = strings.TrimSpace(s)
	parts := strings.Split(s, "/")
	if len(parts) > 2 {
		return Ref{}, fmt.Errorf("%q: use KEY, @global/KEY or @env:name/KEY", s)
	}
	var r Ref
	if len(parts) == 2 {
		seg := parts[0]
		switch {
		case seg == "@global":
			r.Global = true
		case strings.HasPrefix(seg, "@env:"):
			env := seg[len("@env:"):]
			if !envSegRe.MatchString(env) {
				return Ref{}, fmt.Errorf("bad environment %q in %q", env, s)
			}
			r.Env = env
		case strings.HasPrefix(seg, "@"):
			return Ref{}, fmt.Errorf("%q: %w", s, ErrProjectRef)
		default:
			return Ref{}, fmt.Errorf("%q: use KEY, @global/KEY or @env:name/KEY", s)
		}
	}
	key := parts[len(parts)-1]
	if !keyRe.MatchString(key) {
		return Ref{}, fmt.Errorf("bad key %q in %q", key, s)
	}
	r.Key = key
	return r, nil
}

// LegacyRef is a v0.1 reference, which could name another project
type LegacyRef struct {
	Project, Env, Key string
}

// ParseLegacyRef parses v0.1 cloak://[@project/]KEY[?env=name] (for migrate)
func ParseLegacyRef(v string) (LegacyRef, error) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, RefScheme) {
		return LegacyRef{}, fmt.Errorf("not a cloak reference: %q", v)
	}
	rest := v[len(RefScheme):]
	var r LegacyRef
	if i := strings.Index(rest, "?env="); i >= 0 {
		r.Env, rest = rest[i+len("?env="):], rest[:i]
	}
	if strings.HasPrefix(rest, "@") && !strings.HasPrefix(rest, "@env:") && !strings.HasPrefix(rest, "@global/") {
		i := strings.Index(rest, "/")
		if i < 2 {
			return LegacyRef{}, fmt.Errorf("invalid reference %q", v)
		}
		r.Project, rest = rest[1:i], rest[i+1:]
	}
	if strings.HasPrefix(rest, "@env:") {
		i := strings.Index(rest, "/")
		if i < 0 {
			return LegacyRef{}, fmt.Errorf("invalid reference %q", v)
		}
		r.Env, rest = rest[len("@env:"):i], rest[i+1:]
	}
	if !keyRe.MatchString(rest) {
		return LegacyRef{}, fmt.Errorf("invalid reference %q", v)
	}
	r.Key = rest
	return r, nil
}

// Source renders the path form used in .cloak.yaml
func (r Ref) Source() string {
	switch {
	case r.Global:
		return "@global/" + r.Key
	case r.Env != "":
		return "@env:" + r.Env + "/" + r.Key
	}
	return r.Key
}

// String renders the cloak:// form
func (r Ref) String() string { return RefScheme + r.Source() }
