package project

import (
	"fmt"
	"sort"

	"gopkg.in/yaml.v3"

	"github.com/MayR-Labs/cloak-go/internal/dotenv"
)

// Secret is one declared environment variable
//
//	secrets:
//	  DATABASE_URL:                          # same key, this project, required
//	  GITHUB_TOKEN: "@global/GITHUB_TOKEN"   # shorthand for { from: ... }
//	  STAGING_API: "@env:staging/API_URL"
//	  SENTRY_DSN: { optional: true }
//	  ANALYTICS_KEY:
//	    from: "@global/ANALYTICS_KEY"
//	    optional: true
type Secret struct {
	Name     string // the env var the command receives
	From     string // source path ("" means the same key in this project and environment)
	Optional bool
}

// Ref returns where the value comes from
func (s Secret) Ref() (dotenv.Ref, error) {
	if s.From == "" {
		return dotenv.Ref{Key: s.Name}, nil
	}
	return dotenv.ParseSource(s.From)
}

// Secrets is the ordered set of declared secrets, kept sorted by name
type Secrets []Secret

// IsZero lets omitempty drop a missing section but keep an empty one
func (s Secrets) IsZero() bool { return s == nil }

// Get returns the declaration for name
func (s Secrets) Get(name string) (Secret, bool) {
	for _, sec := range s {
		if sec.Name == name {
			return sec, true
		}
	}
	return Secret{}, false
}

// Names returns the declared names, sorted
func (s Secrets) Names() []string {
	out := make([]string, len(s))
	for i, sec := range s {
		out[i] = sec.Name
	}
	sort.Strings(out)
	return out
}

// Set adds or replaces a declaration; it reports whether anything changed
func (c *Config) Set(sec Secret) bool {
	for i, old := range c.Secrets {
		if old.Name == sec.Name {
			if old == sec {
				return false
			}
			c.Secrets[i] = sec
			return true
		}
	}
	if c.Secrets == nil {
		c.Secrets = Secrets{}
	}
	c.Secrets = append(c.Secrets, sec)
	sort.Slice(c.Secrets, func(i, j int) bool { return c.Secrets[i].Name < c.Secrets[j].Name })
	return true
}

// Remove drops a declaration; it reports whether it existed
func (c *Config) Remove(name string) bool {
	for i, old := range c.Secrets {
		if old.Name == name {
			c.Secrets = append(c.Secrets[:i], c.Secrets[i+1:]...)
			return true
		}
	}
	return false
}

// UnmarshalYAML reads the secrets mapping
func (s *Secrets) UnmarshalYAML(n *yaml.Node) error {
	out := Secrets{}
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		*s = out
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: secrets must be a mapping of NAME: source", n.Line)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		sec := Secret{Name: k.Value}
		if err := dotenv.ValidateKey(sec.Name); err != nil {
			return fmt.Errorf("line %d: %w", k.Line, err)
		}
		if seen[sec.Name] {
			return fmt.Errorf("line %d: %s is declared twice", k.Line, sec.Name)
		}
		seen[sec.Name] = true
		switch {
		case v.Kind == yaml.ScalarNode && v.Tag == "!!null":
		case v.Kind == yaml.ScalarNode:
			sec.From = v.Value
		case v.Kind == yaml.MappingNode:
			var long struct {
				From     string `yaml:"from"`
				Optional bool   `yaml:"optional"`
			}
			if err := v.Decode(&long); err != nil {
				return fmt.Errorf("line %d: %s: %w", v.Line, sec.Name, err)
			}
			for j := 0; j+1 < len(v.Content); j += 2 {
				if f := v.Content[j].Value; f != "from" && f != "optional" {
					return fmt.Errorf("line %d: %s: unknown field %q (from, optional)", v.Content[j].Line, sec.Name, f)
				}
			}
			sec.From, sec.Optional = long.From, long.Optional
		default:
			return fmt.Errorf("line %d: %s: expected a source string or { from, optional }", v.Line, sec.Name)
		}
		if sec.From != "" {
			if _, err := dotenv.ParseSource(sec.From); err != nil {
				return fmt.Errorf("line %d: %s: %w", v.Line, sec.Name, err)
			}
		}
		out = append(out, sec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	*s = out
	return nil
}

// valueNode renders one declaration in its shortest form
func (sec Secret) valueNode() *yaml.Node {
	switch {
	case sec.From == "" && !sec.Optional:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: ""}
	case !sec.Optional:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: sec.From, Style: yaml.DoubleQuotedStyle}
	}
	m := &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle}
	if sec.From != "" {
		m.Content = append(m.Content, scalar("from"), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: sec.From, Style: yaml.DoubleQuotedStyle})
	}
	m.Content = append(m.Content, scalar("optional"), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
	for _, n := range m.Content {
		if n.Value == "from" || n.Value == "optional" {
			n.Tag = ""
		}
	}
	return m
}

// node renders the mapping sorted by name, reusing existing entries (and
// their comments) when a declaration hasn't changed
func (s Secrets) node(existing *yaml.Node) *yaml.Node {
	old := map[string][2]*yaml.Node{}
	if existing != nil && existing.Kind == yaml.MappingNode {
		var parsed Secrets
		if err := existing.Decode(&parsed); err == nil {
			for i := 0; i+1 < len(existing.Content); i += 2 {
				name := existing.Content[i].Value
				if prev, ok := parsed.Get(name); ok {
					if cur, ok := s.Get(name); ok && cur == prev {
						old[name] = [2]*yaml.Node{existing.Content[i], existing.Content[i+1]}
					}
				}
			}
		}
	}
	m := &yaml.Node{Kind: yaml.MappingNode}
	if len(s) == 0 {
		m.Style = yaml.FlowStyle
	}
	sorted := append(Secrets(nil), s...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, sec := range sorted {
		if pair, ok := old[sec.Name]; ok {
			m.Content = append(m.Content, pair[0], pair[1])
			continue
		}
		k := scalar(sec.Name)
		k.Tag = ""
		m.Content = append(m.Content, k, sec.valueNode())
	}
	return m
}
