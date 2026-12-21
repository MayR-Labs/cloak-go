//go:build darwin

package agent

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// peerOf identifies the process on the other end of conn: its uid and the
// controlling terminal recorded by the kernel (not anything it claims).
func peerOf(conn *net.UnixConn) (peer, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return peer{}, err
	}
	var cred *unix.Xucred
	var pid int
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		cred, opErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if opErr == nil {
			pid, opErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		}
	}); err != nil {
		return peer{}, err
	}
	if opErr != nil {
		return peer{}, opErr
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return peer{}, fmt.Errorf("process %d: %w", pid, err)
	}
	p := peer{uid: int(cred.Uid)}
	// NODEV (-1) means no controlling terminal
	if kp.Eproc.Tdev != -1 {
		p.tty, p.hasTTY = uint64(uint32(kp.Eproc.Tdev)), true
		if p.sid, err = unix.Getsid(pid); err != nil {
			return peer{}, fmt.Errorf("process %d session: %w", pid, err)
		}
	}
	return p, nil
}

func umask(m int) int { return unix.Umask(m) }
