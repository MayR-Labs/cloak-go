//go:build !darwin && !linux

package agent

import (
	"fmt"
	"net"
)

// Supported reports whether this platform has a terminal-bound agent.
// Elsewhere (Windows, BSDs) every command prompts for the password.
func Supported() bool { return false }

// Serve is not available on this platform
func Serve(string) error {
	return fmt.Errorf("the unlock agent is not supported on this platform; commands will prompt each time")
}

func checkServer(net.Conn) error { return nil }
