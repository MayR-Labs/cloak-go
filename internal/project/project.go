// Package project reads and writes .cloak.yaml, the committed file that ties
// a directory to a vault project by ULID (never by name or path, so projects
// with the same name, moved folders, clones and worktrees all just work) and
// declares which secrets the project needs.
package project

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/MayR-Labs/cloak-go/internal/utils"
)

// FileName is the project file cloak looks for
const FileName = ".cloak.yaml"

// DefaultEnv is used when neither the flag, CLOAK_ENV nor the file sets one
const DefaultEnv = "dev"

// Config is the content of .cloak.yaml. It contains no secrets.
type Config struct {
	Project    string   `yaml:"project"`
	Name       string   `yaml:"name"`
	DefaultEnv string   `yaml:"default_env,omitempty"`
	EnvFiles   []string `yaml:"env_files,omitempty"`
	// Secrets is nil when the file has no secrets section (a v0.1 project)
	Secrets Secrets `yaml:"secrets,omitempty"`

	// Dir is the directory holding the file (not serialised)
	Dir string `yaml:"-"`
}

// ErrNotFound means no .cloak.yaml exists in the directory or its parents
var ErrNotFound = errors.New("no " + FileName + " found (run `cloak init`)")

// Find walks up from dir to the nearest .cloak.yaml
func Find(dir string) (*Config, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	for {
		p := filepath.Join(dir, FileName)
		if utils.FileExists(p) {
			return Load(p)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil, ErrNotFound
		}
		dir = parent
	}
}

// Load reads a .cloak.yaml file
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", path, err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", path, err)
	}
	if c.Project == "" {
		return nil, fmt.Errorf("invalid %s: missing project id", path)
	}
	c.Dir = filepath.Dir(path)
	return &c, nil
}

// Path is the config file's location
func (c *Config) Path() string { return filepath.Join(c.Dir, FileName) }

// Env returns the default environment
func (c *Config) Env() string {
	if c.DefaultEnv != "" {
		return c.DefaultEnv
	}
	return DefaultEnv
}

// Files returns the env files that carry the managed comment, as absolute paths
func (c *Config) Files() []string {
	files := c.EnvFiles
	if len(files) == 0 {
		files = []string{".env"}
	}
	out := make([]string, len(files))
	for i, f := range files {
		if filepath.IsAbs(f) {
			out[i] = f
		} else {
			out[i] = filepath.Join(c.Dir, f)
		}
	}
	return out
}

const header = "# cloak project file: safe to commit, contains no secrets.\n" +
	"# Values live in your local vault; `secrets` lists what this project needs.\n"

// Save writes the config to dir/.cloak.yaml. When the file exists, it is
// updated in place so comments and unknown keys survive.
func (c *Config) Save(dir string) error {
	c.Dir = dir
	path := filepath.Join(dir, FileName)

	var doc yaml.Node
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("invalid %s: %w", path, err)
		}
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, HeadComment: header}}}
	}
	root := doc.Content[0]

	setField(root, "project", scalar(c.Project))
	setField(root, "name", scalar(c.Name))
	if c.DefaultEnv != "" {
		setField(root, "default_env", scalar(c.DefaultEnv))
	} else {
		removeField(root, "default_env")
	}
	if len(c.EnvFiles) > 0 {
		seq := &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle}
		for _, f := range c.EnvFiles {
			seq.Content = append(seq.Content, scalar(f))
		}
		setField(root, "env_files", seq)
	} else {
		removeField(root, "env_files")
	}
	if c.Secrets != nil {
		_, existing := getField(root, "secrets")
		setField(root, "secrets", c.Secrets.node(existing))
	} else {
		removeField(root, "secrets")
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	return utils.WriteFileAtomic(path, buf.Bytes(), 0o644)
}

func scalar(v string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}
}

func getField(m *yaml.Node, key string) (int, *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return i, m.Content[i+1]
		}
	}
	return -1, nil
}

func setField(m *yaml.Node, key string, value *yaml.Node) {
	if i, old := getField(m, key); i >= 0 {
		value.LineComment, value.HeadComment, value.FootComment = old.LineComment, old.HeadComment, old.FootComment
		m.Content[i+1] = value
		return
	}
	m.Content = append(m.Content, scalar(key), value)
	m.Content[len(m.Content)-2].Tag = ""
}

func removeField(m *yaml.Node, key string) {
	if i, _ := getField(m, key); i >= 0 {
		m.Content = append(m.Content[:i], m.Content[i+2:]...)
	}
}
