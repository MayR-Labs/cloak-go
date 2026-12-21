// Package agent implements cloak's unlock agent: a short-lived background
// process (like ssh-agent) that caches an unlocked private key so commands
// don't prompt for a password every time.
//
// Unlocks are bound to the terminal they were made in. The agent looks up the
// connecting process (via the socket's peer credentials) and only serves a
// cached key to processes in the terminal session the password was typed in:
// same controlling terminal, same shell session. Processes with no terminal, such as most AI coding agents,
// background jobs and editor integrations, always get "locked" and must
// prompt, which needs a human at a keyboard.
package agent

import (
	"errors"
	"time"
)

// DefaultTTL is how long an unlock lasts
const DefaultTTL = 15 * time.Minute

// MaxTTL caps --ttl so a typo can't leave a vault unlocked for days
const MaxTTL = 12 * time.Hour

// ErrLocked means there is no cached unlock for this terminal
var ErrLocked = errors.New("locked")

// ErrUnavailable means no agent is running or this platform has none
var ErrUnavailable = errors.New("unlock agent unavailable")

// Request is sent by the client, one per connection, as a JSON line
type Request struct {
	Op         string `json:"op"` // get | put | lock | status | stop
	UserID     string `json:"user_id,omitempty"`
	Username   string `json:"username,omitempty"`
	PrivateKey []byte `json:"private_key,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
	All        bool   `json:"all,omitempty"`
}

// Response is the agent's reply
type Response struct {
	OK         bool      `json:"ok"`
	Error      string    `json:"error,omitempty"`
	UserID     string    `json:"user_id,omitempty"`
	Username   string    `json:"username,omitempty"`
	PrivateKey []byte    `json:"private_key,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	HasTTY     bool      `json:"has_tty"`
	Sessions   int       `json:"sessions"`
}

// Status describes the caller's unlock state
type Status struct {
	Running   bool
	HasTTY    bool
	Unlocked  bool
	Username  string
	ExpiresAt time.Time
	Sessions  int
}

// Unlock is a cached unlock handed back to a client
type Unlock struct {
	UserID     string
	Username   string
	PrivateKey []byte
	ExpiresAt  time.Time
}
