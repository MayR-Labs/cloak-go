package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"time"
)

// Client talks to the agent over its unix socket
type Client struct {
	Socket string
}

func (c *Client) call(req Request) (*Response, error) {
	conn, err := net.DialTimeout("unix", c.Socket, time.Second)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer conn.Close()
	// Never hand a key to (or take one from) a socket another user owns
	if err := checkServer(conn); err != nil {
		return nil, fmt.Errorf("agent socket %s: %w", c.Socket, err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, fmt.Errorf("agent: %w", err)
	}
	var resp Response
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return nil, fmt.Errorf("agent: %w", err)
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("agent: bad response: %w", err)
	}
	return &resp, nil
}

// Get returns the cached unlock for the caller's terminal
func (c *Client) Get() (*Unlock, error) {
	resp, err := c.call(Request{Op: "get"})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		if resp.Error == ErrLocked.Error() {
			return nil, ErrLocked
		}
		return nil, errors.New(resp.Error)
	}
	return &Unlock{UserID: resp.UserID, Username: resp.Username, PrivateKey: resp.PrivateKey, ExpiresAt: resp.ExpiresAt}, nil
}

// Put caches an unlock for the caller's terminal
func (c *Client) Put(userID, username string, priv []byte, ttl time.Duration) (time.Time, error) {
	resp, err := c.call(Request{Op: "put", UserID: userID, Username: username, PrivateKey: priv, TTLSeconds: int(ttl.Seconds())})
	if err != nil {
		return time.Time{}, err
	}
	if !resp.OK {
		return time.Time{}, errors.New(resp.Error)
	}
	return resp.ExpiresAt, nil
}

// Lock forgets the caller's unlock, or every unlock with all
func (c *Client) Lock(all bool) error {
	resp, err := c.call(Request{Op: "lock", All: all})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}

// Status reports the caller's state
func (c *Client) Status() Status {
	resp, err := c.call(Request{Op: "status"})
	if err != nil {
		return Status{}
	}
	return Status{Running: true, HasTTY: resp.HasTTY, Unlocked: resp.OK && resp.Username != "",
		Username: resp.Username, ExpiresAt: resp.ExpiresAt, Sessions: resp.Sessions}
}

// Stop asks the agent to wipe its keys and exit
func (c *Client) Stop() error {
	_, err := c.call(Request{Op: "stop"})
	return err
}

// Ensure starts the agent in the background if it isn't running.
// exe is the cloak binary; args are passed to it (the hidden serve command).
func (c *Client) Ensure(exe string, args []string, logPath string) error {
	if !Supported() {
		return ErrUnavailable
	}
	if c.Status().Running {
		return nil
	}
	_ = os.Remove(c.Socket) // stale socket from a crashed agent
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("agent log: %w", err)
	}
	defer logFile.Close()
	cmd := exec.Command(exe, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start agent: %w", err)
	}
	_ = cmd.Process.Release()
	for i := 0; i < 50; i++ {
		if c.Status().Running {
			return nil
		}
		time.Sleep(40 * time.Millisecond)
	}
	return fmt.Errorf("agent did not start (see %s)", logPath)
}
