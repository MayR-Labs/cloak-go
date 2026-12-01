package redact

import (
	"bytes"
	"strings"
	"testing"
)

func TestMasksSplitSecrets(t *testing.T) {
	var out bytes.Buffer
	w := NewWriter(&out, []string{"supersecret", "abc", "tok_12345"})
	for _, chunk := range []string{"key=super", "secret\n", "token: tok_", "12345 done", " abc"} {
		if _, err := w.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Contains(got, "supersecret") || strings.Contains(got, "tok_12345") {
		t.Fatalf("secret leaked: %q", got)
	}
	want := "key=" + Mask + "\ntoken: " + Mask + " done abc" // "abc" is below MinLength
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
