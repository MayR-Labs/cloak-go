//go:build windows

package agent

import "os/exec"

func detach(*exec.Cmd) {}
