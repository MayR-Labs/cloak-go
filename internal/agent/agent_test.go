//go:build darwin || linux

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// go test runs without a controlling terminal, which is exactly the
// "AI agent / background job" case: the agent must refuse to cache or serve.
func TestAgentRefusesProcessesWithoutTerminal(t *testing.T) {
	dir, err := os.MkdirTemp("", "ck")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "a.sock")
	go func() { _ = Serve(sock) }()
	c := &Client{Socket: sock}
	for i := 0; i < 50 && !c.Status().Running; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	st := c.Status()
	if !st.Running {
		t.Fatal("agent did not start")
	}
	info, err := os.Stat(sock)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket permissions: %v %v", info.Mode(), err)
	}
	if st.HasTTY {
		t.Skip("test is running with a controlling terminal")
	}
	if _, err := c.Put("u", "alice", make([]byte, 32), time.Minute); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Fatalf("Put without a terminal: %v", err)
	}
	if _, err := c.Get(); err != ErrLocked {
		t.Fatalf("Get without a terminal: %v", err)
	}
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
}
