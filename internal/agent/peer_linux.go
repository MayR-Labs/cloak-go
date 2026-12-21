//go:build linux

package agent

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// peerOf identifies the process on the other end of conn: its uid and the
// controlling terminal recorded by the kernel (not anything it claims).
func peerOf(conn *net.UnixConn) (peer, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return peer{}, err
	}
	var cred *unix.Ucred
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		cred, opErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return peer{}, err
	}
	if opErr != nil {
		return peer{}, opErr
	}
	tty, sid, err := ttyOf(int(cred.Pid))
	if err != nil {
		return peer{}, err
	}
	return peer{uid: int(cred.Uid), tty: tty, sid: sid, hasTTY: tty != 0}, nil
}

// ttyOf reads session (field 6) and tty_nr (field 7) from /proc/<pid>/stat
func ttyOf(pid int) (uint64, int, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, err
	}
	// comm (field 2) may contain spaces and parens; fields resume after the last ')'
	i := bytes.LastIndexByte(data, ')')
	if i < 0 {
		return 0, 0, fmt.Errorf("unexpected /proc stat format")
	}
	fields := bytes.Fields(data[i+1:])
	if len(fields) < 5 {
		return 0, 0, fmt.Errorf("unexpected /proc stat format")
	}
	// fields: state ppid pgrp session tty_nr
	n, err := strconv.ParseInt(string(fields[4]), 10, 64)
	if err != nil {
		return 0, 0, err
	}
	sid, err := strconv.Atoi(string(fields[3]))
	if err != nil {
		return 0, 0, err
	}
	return uint64(n), sid, nil
}

func umask(m int) int { return unix.Umask(m) }
