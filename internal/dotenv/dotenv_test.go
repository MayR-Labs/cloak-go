package dotenv

import (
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
		"cloak://KEY":                  {Key: "KEY"},
		"cloak://@shared/TOKEN":        {Project: "shared", Key: "TOKEN"},
		"cloak://@shared/TOKEN?env=ci": {Project: "shared", Key: "TOKEN", Env: "ci"},
		"cloak://KEY?env=staging":      {Key: "KEY", Env: "staging"},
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
	for _, bad := range []string{"cloak://", "cloak://@/KEY", "cloak://1BAD", "cloak://K?foo=bar", "http://x"} {
		if _, err := ParseRef(bad); err == nil {
			t.Errorf("ParseRef(%q) should fail", bad)
		}
	}
	text := "url: cloak://@shared/DB?env=prod and cloak://TOKEN."
	if got := RefPattern.FindAllString(text, -1); len(got) != 2 || got[0] != "cloak://@shared/DB?env=prod" || got[1] != "cloak://TOKEN" {
		t.Errorf("matches: %q", got)
	}
}
