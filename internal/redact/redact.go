// Package redact masks secret values in a stream of output (`cloak run --mask`).
package redact

import (
	"bytes"
	"io"
	"sort"
	"sync"
	"time"
)

// Mask replaces each secret in the output
const Mask = "••••••"

// MinLength skips values too short to mask without mangling normal output
const MinLength = 4

// flushDelay releases a held-back tail when output goes quiet (prompts)
const flushDelay = 75 * time.Millisecond

// Writer masks secrets before writing to the underlying writer. It holds back
// up to len(longest secret)-1 bytes so a secret split across writes is still
// caught, and flushes that tail once output pauses.
type Writer struct {
	mu      sync.Mutex
	out     io.Writer
	secrets [][]byte
	maxLen  int
	buf     []byte
	timer   *time.Timer
}

// NewWriter returns a masking writer for the given secret values
func NewWriter(out io.Writer, values []string) *Writer {
	w := &Writer{out: out}
	seen := map[string]bool{}
	for _, v := range values {
		if len(v) < MinLength || seen[v] {
			continue
		}
		seen[v] = true
		w.secrets = append(w.secrets, []byte(v))
		if len(v) > w.maxLen {
			w.maxLen = len(v)
		}
	}
	// Longest first so a secret containing another is masked whole
	sort.Slice(w.secrets, func(i, j int) bool { return len(w.secrets[i]) > len(w.secrets[j]) })
	return w
}

// Write implements io.Writer
func (w *Writer) Write(p []byte) (int, error) {
	if len(w.secrets) == 0 {
		return w.out.Write(p)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	w.buf = w.mask(w.buf)
	keep := w.maxLen - 1
	if len(w.buf) > keep {
		cut := len(w.buf) - keep
		if _, err := w.out.Write(w.buf[:cut]); err != nil {
			return 0, err
		}
		w.buf = append(w.buf[:0], w.buf[cut:]...)
	}
	if len(w.buf) > 0 {
		if w.timer == nil {
			w.timer = time.AfterFunc(flushDelay, func() { _ = w.Flush() })
		} else {
			w.timer.Reset(flushDelay)
		}
	}
	return len(p), nil
}

func (w *Writer) mask(b []byte) []byte {
	for _, s := range w.secrets {
		if bytes.Contains(b, s) {
			b = bytes.ReplaceAll(b, s, []byte(Mask))
		}
	}
	return b
}

// Flush writes any held-back bytes
func (w *Writer) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) == 0 {
		return nil
	}
	_, err := w.out.Write(w.mask(w.buf))
	w.buf = w.buf[:0]
	return err
}
