// Package project reads and writes .cloak.yaml, the committed file that ties
// a directory to a vault project by ULID (never by name or path, so projects
// with the same name, moved folders, clones and worktrees all just work).
package project

import (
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

// Env returns the default environment
func (c *Config) Env() string {
	if c.DefaultEnv != "" {
		return c.DefaultEnv
	}
	return DefaultEnv
}

// Files returns the env files to resolve, as absolute paths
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

// Save writes the config to dir/.cloak.yaml
func (c *Config) Save(dir string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	header := "# cloak project file: safe to commit, contains no secrets.\n" +
		"# Values live in your local vault; .env files hold cloak:// references.\n"
	return utils.WriteFileAtomic(filepath.Join(dir, FileName), append([]byte(header), data...), 0o644)
}
