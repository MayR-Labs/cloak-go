// Package ulid generates ULIDs: 128-bit, lexicographically sortable IDs
// (48-bit millisecond timestamp + 80 random bits, Crockford base32).
package ulid

import (
	"crypto/rand"
	"encoding/binary"
	"strings"
	"time"
)

const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// New returns a new ULID string for the current time
func New() string {
	return At(time.Now())
}

// At returns a new ULID string for t
func At(t time.Time) string {
	var b [16]byte
	ms := uint64(t.UnixMilli())
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], ms)
	copy(b[:6], ts[2:])
	if _, err := rand.Read(b[6:]); err != nil {
		panic("ulid: crypto/rand failed: " + err.Error())
	}
	return encode(b)
}

// encode writes 128 bits as 26 base32 characters (the first carries 3 bits)
func encode(b [16]byte) string {
	var out [26]byte
	hi := binary.BigEndian.Uint64(b[:8])
	lo := binary.BigEndian.Uint64(b[8:])
	for i := 25; i >= 0; i-- {
		out[i] = alphabet[lo&0x1f]
		lo = lo>>5 | hi<<59
		hi >>= 5
	}
	return string(out[:])
}

// Valid reports whether s looks like a ULID
func Valid(s string) bool {
	if len(s) != 26 || s[0] > '7' {
		return false
	}
	for _, c := range strings.ToUpper(s) {
		if !strings.ContainsRune(alphabet, c) {
			return false
		}
	}
	return true
}
