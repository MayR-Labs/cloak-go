package ulid

import (
	"testing"
	"time"
)

func TestNewIsValidAndSortable(t *testing.T) {
	a := At(time.UnixMilli(1_700_000_000_000))
	b := At(time.UnixMilli(1_700_000_000_001))
	if !Valid(a) || !Valid(b) {
		t.Fatalf("invalid ULIDs %q %q", a, b)
	}
	if a[:10] >= b[:10] {
		t.Errorf("timestamps not sortable: %s >= %s", a, b)
	}
	if New() == New() {
		t.Error("ULIDs must be unique")
	}
	// Known timestamp prefix from the ULID spec example
	if got := At(time.UnixMilli(1469918176385))[:10]; got != "01ARYZ6S41" {
		t.Errorf("timestamp prefix = %s, want 01ARYZ6S41", got)
	}
	for _, bad := range []string{"", "short", "8ZZZZZZZZZZZZZZZZZZZZZZZZZ", "01ARYZ6S41TSV4RRFFQ69G5FAU"} {
		if Valid(bad) {
			t.Errorf("Valid(%q) = true", bad)
		}
	}
}
