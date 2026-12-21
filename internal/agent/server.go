//go:build darwin || linux

package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/MayR-Labs/cloak-go/internal/crypto"
)

// idleExit is how long the agent lingers with no unlocks before exiting
const idleExit = 2 * time.Minute

type session struct {
	userID    string
	username  string
	priv      []byte
	expiresAt time.Time
}

// termKey identifies a terminal session: the tty device plus the session
// ID of the shell running in it. Device numbers are reused as soon as a
// terminal closes, so the tty alone would hand an unlock to the next
// terminal that happens to get the same device.
type termKey struct {
	tty uint64
	sid int
}

// Server holds unlocks keyed by the caller's terminal session
type Server struct {
	mu        sync.Mutex
	sessions  map[termKey]*session
	lastBusy  time.Time
	listener  net.Listener
	stopOnce  sync.Once
	stoppedCh chan struct{}
}

// Supported reports whether this platform has a terminal-bound agent
func Supported() bool { return true }

// Serve runs the agent on socket until stopped or idle
func Serve(socket string) error {
	if c := (&Client{Socket: socket}); c.Status().Running {
		return fmt.Errorf("an agent is already running on %s", socket)
	}
	_ = os.Remove(socket)
	old := umask(0o177)
	l, err := net.Listen("unix", socket)
	umask(old)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", socket, err)
	}
	_ = os.Chmod(socket, 0o600)
	s := &Server{sessions: map[termKey]*session{}, lastBusy: time.Now(), listener: l, stoppedCh: make(chan struct{})}
	log.Printf("cloak agent started (pid %d)", os.Getpid())

	go s.sweep()
	for {
		conn, err := l.Accept()
		if err != nil {
			select {
			case <-s.stoppedCh:
				_ = os.Remove(socket)
				log.Printf("cloak agent stopped")
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("accept: %v", err)
			continue
		}
		go s.handle(conn.(*net.UnixConn))
	}
}

func (s *Server) stop() {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		for k, sess := range s.sessions {
			crypto.Zero(sess.priv)
			delete(s.sessions, k)
		}
		s.mu.Unlock()
		close(s.stoppedCh)
		s.listener.Close()
	})
}

func (s *Server) sweep() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.stoppedCh:
			return
		case now := <-t.C:
			s.mu.Lock()
			for k, sess := range s.sessions {
				if now.After(sess.expiresAt) {
					crypto.Zero(sess.priv)
					delete(s.sessions, k)
					log.Printf("unlock for %s expired", sess.username)
				}
			}
			idle := len(s.sessions) == 0 && now.Sub(s.lastBusy) > idleExit
			s.mu.Unlock()
			if idle {
				s.stop()
				return
			}
		}
	}
}

func (s *Server) handle(conn *net.UnixConn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reply := func(r Response) { _ = json.NewEncoder(conn).Encode(r) }

	peer, err := peerOf(conn)
	if err != nil {
		reply(Response{Error: "cannot identify caller: " + err.Error()})
		return
	}
	if peer.uid != os.Getuid() {
		reply(Response{Error: "caller belongs to another user"})
		return
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return
	}
	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		reply(Response{Error: "bad request"})
		return
	}
	defer crypto.Zero(req.PrivateKey)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastBusy = time.Now()
	base := Response{HasTTY: peer.hasTTY, Sessions: len(s.sessions)}

	switch req.Op {
	case "status":
		base.OK = true
		if sess := s.live(peer); sess != nil {
			base.Username, base.ExpiresAt = sess.username, sess.expiresAt
		}
		reply(base)
	case "get":
		sess := s.live(peer)
		if sess == nil {
			base.Error = ErrLocked.Error()
			reply(base)
			return
		}
		base.OK, base.UserID, base.Username, base.ExpiresAt = true, sess.userID, sess.username, sess.expiresAt
		base.PrivateKey = sess.priv
		reply(base)
	case "put":
		if !peer.hasTTY {
			base.Error = "refusing to cache an unlock for a process without a terminal"
			reply(base)
			return
		}
		ttl := time.Duration(req.TTLSeconds) * time.Second
		if ttl <= 0 {
			ttl = DefaultTTL
		}
		if ttl > MaxTTL {
			ttl = MaxTTL
		}
		if old := s.sessions[peer.key()]; old != nil {
			crypto.Zero(old.priv)
		}
		sess := &session{userID: req.UserID, username: req.Username,
			priv: append([]byte(nil), req.PrivateKey...), expiresAt: time.Now().Add(ttl)}
		s.sessions[peer.key()] = sess
		log.Printf("unlocked %s for tty %#x session %d until %s", sess.username, peer.tty, peer.sid, sess.expiresAt.Format(time.Kitchen))
		base.OK, base.Username, base.ExpiresAt, base.Sessions = true, sess.username, sess.expiresAt, len(s.sessions)
		reply(base)
	case "lock":
		for k, sess := range s.sessions {
			if req.All || (peer.hasTTY && k == peer.key()) {
				crypto.Zero(sess.priv)
				delete(s.sessions, k)
			}
		}
		base.OK, base.Sessions = true, len(s.sessions)
		reply(base)
	case "stop":
		base.OK = true
		reply(base)
		go s.stop()
	default:
		base.Error = "unknown op"
		reply(base)
	}
}

// live returns the caller's unexpired session (caller holds s.mu)
func (s *Server) live(p peer) *session {
	if !p.hasTTY {
		return nil
	}
	sess := s.sessions[p.key()]
	if sess == nil {
		return nil
	}
	if time.Now().After(sess.expiresAt) {
		crypto.Zero(sess.priv)
		delete(s.sessions, p.key())
		return nil
	}
	return sess
}

type peer struct {
	uid    int
	tty    uint64
	sid    int // session ID of the caller (its terminal's shell session)
	hasTTY bool
}

func (p peer) key() termKey { return termKey{tty: p.tty, sid: p.sid} }

// checkServer verifies the agent at the other end runs as this user
func checkServer(conn net.Conn) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("not a unix socket")
	}
	p, err := peerOf(uc)
	if err != nil {
		return err
	}
	if p.uid != os.Getuid() {
		return fmt.Errorf("owned by another user (uid %d)", p.uid)
	}
	return nil
}
