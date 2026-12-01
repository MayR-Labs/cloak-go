// Package scan finds plaintext secrets in .env files: on disk (`cloak scan`)
// and in staged git changes (the pre-commit hook).
package scan

import (
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/MayR-Labs/cloak-go/internal/dotenv"
)

// Finding is a key with what looks like a real secret value
type Finding struct {
	File   string
	Key    string
	Reason string
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
	".next": true, ".nuxt": true, ".venv": true, "venv": true, "__pycache__": true, ".turbo": true,
}

var secretKeyRe = regexp.MustCompile(`(?i)(secret|token|password|passwd|pwd|private|credential|api[_-]?key|access[_-]?key|auth|dsn|database_url|db_url|conn(ection)?_?str)`)

// knownPrefixes catch well-known credential formats regardless of key name
var knownPrefixes = []string{"sk_live_", "sk_test_", "rk_live_", "ghp_", "gho_", "ghs_", "github_pat_", "xoxb-", "xoxp-",
	"AKIA", "ASIA", "AIza", "glpat-", "sk-ant-", "sk-proj-", "-----BEGIN", "SG.", "npm_"}

// IsEnvFile reports whether a file name looks like a dotenv file with real values
func IsEnvFile(name string) bool {
	base := filepath.Base(name)
	lower := strings.ToLower(base)
	for _, suffix := range []string{".example", ".sample", ".template", ".dist", ".defaults", ".encrypted", ".meta", ".schema"} {
		if strings.HasSuffix(lower, suffix) {
			return false
		}
	}
	return lower == ".env" || strings.HasPrefix(lower, ".env.") || strings.HasSuffix(lower, ".env")
}

// Content checks one file's content
func Content(file, content string) []Finding {
	f, err := dotenv.Parse(content)
	if err != nil {
		return nil
	}
	var out []Finding
	for _, e := range f.Entries() {
		if reason := looksSecret(e.Key, e.Value); reason != "" {
			out = append(out, Finding{File: file, Key: e.Key, Reason: reason})
		}
	}
	return out
}

func looksSecret(key, value string) string {
	v := strings.TrimSpace(value)
	if v == "" || dotenv.IsRef(v) {
		return ""
	}
	for _, p := range knownPrefixes {
		if strings.HasPrefix(v, p) {
			return "known credential format"
		}
	}
	if strings.Contains(v, "://") && strings.Contains(v, "@") && strings.Contains(v[strings.Index(v, "://")+3:], ":") {
		return "URL with embedded credentials"
	}
	placeholder := strings.ToLower(v)
	for _, p := range []string{"changeme", "change_me", "xxx", "your_", "your-", "<", "todo", "example", "placeholder", "localhost", "true", "false"} {
		if strings.Contains(placeholder, p) {
			return ""
		}
	}
	if secretKeyRe.MatchString(key) && len(v) >= 8 {
		return "secret-looking key with a plaintext value"
	}
	if len(v) >= 24 && entropy(v) > 4.0 {
		return "high-entropy value"
	}
	return ""
}

func entropy(s string) float64 {
	counts := map[rune]float64{}
	for _, r := range s {
		counts[r]++
	}
	var h float64
	n := float64(len([]rune(s)))
	for _, c := range counts {
		p := c / n
		h -= p * math.Log2(p)
	}
	return h
}

// Dir walks root and checks every env file
func Dir(root string) ([]Finding, error) {
	var out []Finding
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !IsEnvFile(d.Name()) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil || len(data) > 1<<20 {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		out = append(out, Content(rel, string(data))...)
		return nil
	})
	return out, err
}

// GitTracked returns env files tracked by git under root
func GitTracked(root string) []string {
	out, err := exec.Command("git", "-C", root, "ls-files").Output()
	if err != nil {
		return nil
	}
	var files []string
	for _, f := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if f != "" && IsEnvFile(f) {
			files = append(files, f)
		}
	}
	return files
}

// GitHistory returns env files that were ever committed under root
func GitHistory(root string) []string {
	out, err := exec.Command("git", "-C", root, "log", "--all", "--pretty=format:", "--name-only", "--diff-filter=A").Output()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	for _, f := range strings.Split(string(out), "\n") {
		f = strings.TrimSpace(f)
		if f != "" && IsEnvFile(f) {
			seen[f] = true
		}
	}
	files := make([]string, 0, len(seen))
	for f := range seen {
		files = append(files, f)
	}
	sort.Strings(files)
	return files
}

// Staged checks env files in the git index (what is about to be committed)
func Staged(root string) ([]Finding, error) {
	out, err := exec.Command("git", "-C", root, "diff", "--cached", "--name-only", "--diff-filter=ACMR").Output()
	if err != nil {
		return nil, err
	}
	var findings []Finding
	for _, f := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if f == "" || !IsEnvFile(f) {
			continue
		}
		content, err := exec.Command("git", "-C", root, "show", ":"+f).Output()
		if err != nil {
			continue
		}
		findings = append(findings, Content(f, string(content))...)
	}
	return findings, nil
}
