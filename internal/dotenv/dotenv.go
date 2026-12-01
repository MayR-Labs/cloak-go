// Package dotenv parses and writes .env files while keeping comments and
// layout, and resolves cloak:// references.
package dotenv

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// RefScheme prefixes a value that cloak resolves from the vault
const RefScheme = "cloak://"

// Line is one logical line of a .env file. Entries may span several physical
// lines (multi-line quoted values); Raw keeps the original text.
type Line struct {
	Raw     string // original text, without the trailing newline
	IsEntry bool
	Export  bool // "export KEY=..."
	Key     string
	Value   string // unquoted, unescaped value
}

// File is a parsed .env file
type File struct {
	Lines []Line
}

var keyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// Parse parses .env content. It accepts KEY=value, export KEY=value, single
// and double quotes (double quotes support \n, \t, \" and \\ escapes and may
// span lines), backticks, and # comments.
func Parse(data string) (*File, error) {
	data = strings.ReplaceAll(data, "\r\n", "\n")
	data = strings.TrimPrefix(data, "\uFEFF")
	phys := strings.Split(data, "\n")
	if len(phys) > 0 && phys[len(phys)-1] == "" {
		phys = phys[:len(phys)-1]
	}
	f := &File{}
	for i := 0; i < len(phys); i++ {
		raw := phys[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			f.Lines = append(f.Lines, Line{Raw: raw})
			continue
		}
		rest := trimmed
		export := false
		if strings.HasPrefix(rest, "export ") || strings.HasPrefix(rest, "export\t") {
			export = true
			rest = strings.TrimSpace(rest[len("export"):])
		}
		eq := strings.IndexByte(rest, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("line %d: expected KEY=value", i+1)
		}
		key := strings.TrimSpace(rest[:eq])
		if !keyRe.MatchString(key) {
			return nil, fmt.Errorf("line %d: invalid key %q", i+1, key)
		}
		val := strings.TrimLeft(rest[eq+1:], " \t")

		if len(val) > 0 && (val[0] == '"' || val[0] == '\'' || val[0] == '`') {
			q := val[0]
			body := val[1:]
			start := i
			// Keep reading physical lines until the closing quote
			for {
				if end := closingQuote(body, q); end >= 0 {
					value := body[:end]
					if q == '"' {
						value = unescape(value)
					}
					f.Lines = append(f.Lines, Line{Raw: strings.Join(phys[start:i+1], "\n"), IsEntry: true, Export: export, Key: key, Value: value})
					break
				}
				if i+1 >= len(phys) {
					return nil, fmt.Errorf("line %d: unterminated %c quote for %s", start+1, q, key)
				}
				i++
				body += "\n" + phys[i]
			}
			continue
		}
		// Unquoted: an inline comment needs whitespace before '#'
		if idx := inlineComment(val); idx >= 0 {
			val = val[:idx]
		}
		f.Lines = append(f.Lines, Line{Raw: raw, IsEntry: true, Export: export, Key: key, Value: strings.TrimSpace(val)})
	}
	return f, nil
}

func closingQuote(s string, q byte) int {
	for i := 0; i < len(s); i++ {
		if q == '"' && s[i] == '\\' {
			i++
			continue
		}
		if s[i] == q {
			return i
		}
	}
	return -1
}

func inlineComment(s string) int {
	for i := 1; i < len(s); i++ {
		if s[i] == '#' && (s[i-1] == ' ' || s[i-1] == '\t') {
			return i
		}
	}
	return -1
}

func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '"', '\\', '$':
				b.WriteByte(s[i+1])
			default:
				b.WriteByte('\\')
				b.WriteByte(s[i+1])
			}
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Quote renders a value so Parse (and common dotenv loaders) read it back
// unchanged. Values with '$' use single quotes so loaders that expand
// variables (dotenv-expand, Next.js) leave them alone.
func Quote(v string) string {
	if v == "" {
		return `""`
	}
	if strings.ContainsRune(v, '$') && !strings.ContainsAny(v, "'\n\r") {
		return "'" + v + "'"
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "$", `\$`)
	return `"` + r.Replace(v) + `"`
}

// FormatEntry renders KEY="value"
func FormatEntry(key, value string, export bool) string {
	prefix := ""
	if export {
		prefix = "export "
	}
	return prefix + key + "=" + Quote(value)
}

// String renders the file, keeping non-entry lines and the raw text of
// entries as they were
func (f *File) String() string {
	var b strings.Builder
	for _, l := range f.Lines {
		b.WriteString(l.Raw)
		b.WriteByte('\n')
	}
	return b.String()
}

// Entries returns key/value pairs in file order (later duplicates win in Map)
func (f *File) Entries() []Line {
	var out []Line
	for _, l := range f.Lines {
		if l.IsEntry {
			out = append(out, l)
		}
	}
	return out
}

// Map returns the entries as a map
func (f *File) Map() map[string]string {
	m := map[string]string{}
	for _, l := range f.Entries() {
		m[l.Key] = l.Value
	}
	return m
}

// SetValue replaces an entry's value (re-rendering its line) or appends it
func (f *File) SetValue(key, value string) {
	for i, l := range f.Lines {
		if l.IsEntry && l.Key == key {
			f.Lines[i].Value = value
			f.Lines[i].Raw = FormatEntry(key, value, l.Export)
			return
		}
	}
	f.Lines = append(f.Lines, Line{Raw: FormatEntry(key, value, false), IsEntry: true, Key: key, Value: value})
}

// Render writes values as a fresh .env file with a header comment, keys sorted
func Render(header string, values map[string]string) string {
	var b strings.Builder
	for _, h := range strings.Split(strings.TrimSpace(header), "\n") {
		if h != "" {
			b.WriteString("# " + h + "\n")
		}
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString(FormatEntry(k, values[k], false) + "\n")
	}
	return b.String()
}
