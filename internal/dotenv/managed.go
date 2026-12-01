package dotenv

import (
	"fmt"
	"sort"
	"strings"
)

// The managed block cloak keeps at the top of .env files:
//
//	# Cloak Managed Secrets
//	# The below keys are managed by cloak: see .cloak.yaml
//	# DATABASE_URL
//	# STRIPE_KEY
const (
	managedTitle = "# Cloak Managed Secrets"
	managedNote  = "# The below keys are managed by cloak: see .cloak.yaml"
)

// ValidateKey checks an env var name
func ValidateKey(key string) error {
	if !keyRe.MatchString(key) {
		return fmt.Errorf("invalid key %q: use letters, digits, '_', '.' or '-', not starting with a digit", key)
	}
	return nil
}

// ManagedBlock renders the block for keys (sorted), or "" for no keys
func ManagedBlock(keys []string) string {
	if len(keys) == 0 {
		return ""
	}
	sorted := append([]string(nil), keys...)
	sort.Strings(sorted)
	lines := []string{managedTitle, managedNote}
	for _, k := range sorted {
		lines = append(lines, "# "+k)
	}
	return strings.Join(lines, "\n")
}

// ManagedKeys returns the keys listed in the file's managed block
func (f *File) ManagedKeys() []string {
	start, end := f.managedRange()
	if start < 0 {
		return nil
	}
	var keys []string
	for _, l := range f.Lines[start+2 : end] {
		keys = append(keys, strings.TrimSpace(strings.TrimPrefix(l.Raw, "#")))
	}
	return keys
}

// managedRange finds [start, end) of the block's lines, or -1
func (f *File) managedRange() (int, int) {
	for i, l := range f.Lines {
		if strings.TrimSpace(l.Raw) != managedTitle {
			continue
		}
		end := i + 1
		if end < len(f.Lines) && strings.TrimSpace(f.Lines[end].Raw) == managedNote {
			end++
		}
		for end < len(f.Lines) && !f.Lines[end].IsEntry {
			raw := strings.TrimSpace(f.Lines[end].Raw)
			if !strings.HasPrefix(raw, "# ") || !keyRe.MatchString(strings.TrimSpace(raw[2:])) {
				break
			}
			end++
		}
		return i, end
	}
	return -1, -1
}

// SetManagedBlock replaces (or inserts at the top) the managed block. An
// empty key list removes it. It reports whether the file changed.
func (f *File) SetManagedBlock(keys []string) bool {
	before := f.String()
	start, end := f.managedRange()
	if start >= 0 {
		// Also drop one blank separator line after the block
		if end < len(f.Lines) && strings.TrimSpace(f.Lines[end].Raw) == "" {
			end++
		}
		f.Lines = append(f.Lines[:start], f.Lines[end:]...)
		if start > 0 {
			start = 0 // always move the block to the top
		}
	}
	if block := ManagedBlock(keys); block != "" {
		var add []Line
		for _, raw := range strings.Split(block, "\n") {
			add = append(add, Line{Raw: raw})
		}
		if len(f.Lines) > 0 {
			add = append(add, Line{Raw: ""})
		}
		f.Lines = append(add, f.Lines...)
	}
	return f.String() != before
}

// Remove deletes entries for keys; it returns the keys it removed
func (f *File) Remove(keys []string) []string {
	drop := map[string]bool{}
	for _, k := range keys {
		drop[k] = true
	}
	var removed []string
	out := f.Lines[:0]
	for _, l := range f.Lines {
		if l.IsEntry && drop[l.Key] {
			removed = append(removed, l.Key)
			continue
		}
		out = append(out, l)
	}
	f.Lines = out
	return removed
}
