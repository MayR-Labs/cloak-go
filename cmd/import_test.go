package cmd

import (
	"reflect"
	"testing"
)

func TestParseSelection(t *testing.T) {
	names := []string{"APP", "DB", "STRIPE", "TOKEN", "PORT"}
	cases := map[string][]string{
		"1":         {"APP"},
		"3-4":       {"STRIPE", "TOKEN"},
		"5, 1":      {"APP", "PORT"},
		"2,TOKEN 2": {"DB", "TOKEN"},
		"1-5":       names,
	}
	for in, want := range cases {
		got, err := parseSelection(in, names)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("parseSelection(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "0", "6", "4-2", "1-9", "NOPE", "x-y"} {
		if _, err := parseSelection(bad, names); err == nil {
			t.Errorf("parseSelection(%q) should fail", bad)
		}
	}
}
