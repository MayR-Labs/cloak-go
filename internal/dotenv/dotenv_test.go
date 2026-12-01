package dotenv

import (
	"errors"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	src := `# comment
PLAIN=hello world # trailing comment
export EXPORTED=yes
DQ="line1\nline2 \"quoted\""
SQ='raw $HOME \n'
MULTI="first
second"
EMPTY=
HASH=abc#notcomment
REF="cloak://DATABASE_URL"
`
	f, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	m := f.Map()
	want := map[string]string{
		"PLAIN":    "hello world",
		"EXPORTED": "yes",
		"DQ":       "line1\nline2 \"quoted\"",
		"SQ":       `raw $HOME \n`,
		"MULTI":    "first\nsecond",
		"EMPTY":    "",
		"HASH":     "abc#notcomment",
		"REF":      "cloak://DATABASE_URL",
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %q, want %q", k, m[k], v)
		}
	}
	if f.String() != src {
		t.Errorf("round trip changed the file:\n%s", f.String())
	}
}

func TestQuoteRoundTrip(t *testing.T) {
	for _, v := range []string{"", "simple", "with space", `a"b\c`, "multi\nline", "p$ss", "it's $x", "#hash", "tab\there"} {
		f, err := Parse(FormatEntry("K", v, false) + "\n")
		if err != nil {
			t.Fatalf("%q: %v", v, err)
		}
		if got := f.Map()["K"]; got != v {
			t.Errorf("round trip %q -> %q", v, got)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, bad := range []string{"NOEQUALS", "1KEY=x", `K="unterminated`} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) should fail", bad)
		}
	}
}

func TestRefs(t *testing.T) {
	cases := map[string]Ref{
		"cloak://KEY":              {Key: "KEY"},
		"cloak://@global/TOKEN":    {Global: true, Key: "TOKEN"},
		"cloak://@env:staging/KEY": {Env: "staging", Key: "KEY"},
	}
	for in, want := range cases {
		got, err := ParseRef(in)
		if err != nil || got != want {
			t.Errorf("ParseRef(%q) = %+v, %v", in, got, err)
		}
		if got.String() != in {
			t.Errorf("String() = %q, want %q", got.String(), in)
		}
	}
	// Deprecated v0.1 form
	if r, err := ParseRef("cloak://TOKEN?env=ci"); err != nil || r.Env != "ci" || !r.LegacyEnv || r.String() != "cloak://@env:ci/TOKEN" {
		t.Errorf("legacy ?env= = %+v, %v", r, err)
	}
	if _, err := ParseSource("@shared/TOKEN"); !errors.Is(err, ErrProjectRef) {
		t.Errorf("project refs must be rejected with ErrProjectRef, got %v", err)
	}
	for _, bad := range []string{"cloak://", "cloak://@/KEY", "cloak://1BAD", "cloak://K?foo=bar", "http://x",
		"cloak://@global/@env:ci/K", "cloak://@env:BAD/K", "cloak://plain/K", "cloak://@env:ci/K?env=dev", "cloak://@global/K?env=ci"} {
		if _, err := ParseRef(bad); err == nil {
			t.Errorf("ParseRef(%q) should fail", bad)
		}
	}
	text := "url: cloak://@env:prod/DB and cloak://TOKEN. g: cloak://@global/GH old: cloak://X?env=ci"
	got := RefPattern.FindAllString(text, -1)
	if len(got) != 4 || got[0] != "cloak://@env:prod/DB" || got[1] != "cloak://TOKEN" || got[2] != "cloak://@global/GH" || got[3] != "cloak://X?env=ci" {
		t.Errorf("matches: %q", got)
	}
	for in, want := range map[string]LegacyRef{
		"cloak://A":                {Key: "A"},
		"cloak://@shared/TOKEN":    {Project: "shared", Key: "TOKEN"},
		"cloak://@shared/T?env=ci": {Project: "shared", Env: "ci", Key: "T"},
		"cloak://B?env=dev":        {Env: "dev", Key: "B"},
	} {
		if got, err := ParseLegacyRef(in); err != nil || got != want {
			t.Errorf("ParseLegacyRef(%q) = %+v, %v", in, got, err)
		}
	}
}

func TestManagedBlock(t *testing.T) {
	f, _ := Parse("APP=demo\n# keep me\nSECRET=x\n")
	f.Remove([]string{"SECRET"})
	if !f.SetManagedBlock([]string{"STRIPE_KEY", "A_KEY", "DATABASE_URL"}) {
		t.Fatal("expected a change")
	}
	want := `# Cloak Managed Secrets
# The below keys are managed by cloak: see .cloak.yaml
# A_KEY
# DATABASE_URL
# STRIPE_KEY

APP=demo
# keep me
`
	if f.String() != want {
		t.Fatalf("got:\n%s", f.String())
	}
	// Re-parse: block is recognised, updated in place, no duplicate
	g, _ := Parse(f.String())
	if got := g.ManagedKeys(); len(got) != 3 || got[0] != "A_KEY" {
		t.Fatalf("ManagedKeys = %v", got)
	}
	if g.SetManagedBlock([]string{"DATABASE_URL", "STRIPE_KEY", "A_KEY"}) {
		t.Error("same keys must not change the file")
	}
	g.SetManagedBlock([]string{"B"})
	if strings.Count(g.String(), "Cloak Managed Secrets") != 1 || !strings.Contains(g.String(), "# B\n\nAPP=demo") {
		t.Fatalf("update:\n%s", g.String())
	}
	g.SetManagedBlock(nil)
	if g.String() != "APP=demo\n# keep me\n" {
		t.Fatalf("remove:\n%q", g.String())
	}
	// A block in a file that only has the block
	h := &File{}
	h.SetManagedBlock([]string{"K"})
	if strings.HasSuffix(h.String(), "\n\n") {
		t.Errorf("trailing blank line in block-only file: %q", h.String())
	}
}
