package dotenv

import (
	"fmt"
	"regexp"
	"strings"
)

// Ref is a parsed cloak:// reference
//
//	cloak://DATABASE_URL                 key in the current project/environment
//	cloak://@shared/GITHUB_TOKEN         key in another project (slug or id)
//	cloak://@shared/GITHUB_TOKEN?env=ci  ...in a specific environment
type Ref struct {
	Project string // "" means the current project
	Key     string
	Env     string // "" means the current environment
}

// RefPattern finds references inside arbitrary text (for `cloak inject`)
var RefPattern = regexp.MustCompile(`cloak://(@[A-Za-z0-9][A-Za-z0-9_-]*/)?[A-Za-z_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?(\?env=[a-z0-9][a-z0-9_-]*)?`)

// IsRef reports whether a value is a cloak:// reference
func IsRef(v string) bool { return strings.HasPrefix(strings.TrimSpace(v), RefScheme) }

// ParseRef parses a cloak:// reference
func ParseRef(v string) (Ref, error) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, RefScheme) {
		return Ref{}, fmt.Errorf("not a cloak reference: %q", v)
	}
	rest := v[len(RefScheme):]
	var r Ref
	if i := strings.Index(rest, "?"); i >= 0 {
		q := rest[i+1:]
		rest = rest[:i]
		if !strings.HasPrefix(q, "env=") || len(q) == 4 {
			return Ref{}, fmt.Errorf("invalid reference %q: only ?env=<name> is supported", v)
		}
		r.Env = q[4:]
	}
	if strings.HasPrefix(rest, "@") {
		i := strings.Index(rest, "/")
		if i < 2 {
			return Ref{}, fmt.Errorf("invalid reference %q: expected cloak://@project/KEY", v)
		}
		r.Project = rest[1:i]
		rest = rest[i+1:]
	}
	if !keyRe.MatchString(rest) {
		return Ref{}, fmt.Errorf("invalid reference %q: bad key %q", v, rest)
	}
	r.Key = rest
	return r, nil
}

// String renders the reference
func (r Ref) String() string {
	s := RefScheme
	if r.Project != "" {
		s += "@" + r.Project + "/"
	}
	s += r.Key
	if r.Env != "" {
		s += "?env=" + r.Env
	}
	return s
}
