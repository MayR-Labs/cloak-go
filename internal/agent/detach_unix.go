//go:build !windows

package agent

import (
	"os/exec"
	"syscall"
)

// detach starts the agent in its own session so it outlives the terminal
// command that spawned it and has no controlling terminal itself
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
