// Package vault implements cloak's business logic on top of the store:
// users and authentication, projects, environments, encrypted values,
// access control and the audit log.
//
// Read access is enforced cryptographically (no wrapped project key, no
// plaintext). Write roles (editor vs viewer) and user management are enforced
// by this package; see docs/security.md for what that does and doesn't cover.
package vault

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/MayR-Labs/cloak-go/internal/crypto"
	"github.com/MayR-Labs/cloak-go/internal/paths"
	"github.com/MayR-Labs/cloak-go/internal/store"
	"github.com/MayR-Labs/cloak-go/internal/ulid"
)

// ErrBadCredentials is deliberately vague: it doesn't say which part was wrong
var ErrBadCredentials = errors.New("invalid username or password")

// ErrForbidden is returned when the user's role doesn't allow an action
var ErrForbidden = errors.New("permission denied")

// MinPasswordLength is enforced when creating users or changing passwords
const MinPasswordLength = 8

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,31}$`)

// Vault is an open vault database
type Vault struct {
	st *store.Store
}

// User is a vault user (no secrets)
type User struct {
	ID        string
	Username  string
	IsAdmin   bool
	PublicKey *[32]byte
	CreatedAt time.Time
}

// Session is an authenticated user holding their unwrapped private key
type Session struct {
	User
	v    *Vault
	priv *[32]byte
}

// Open opens the vault in the cloak home directory
func Open() (*Vault, error) {
	home, err := paths.EnsureHome()
	if err != nil {
		return nil, err
	}
	return OpenAt(paths.DBPath(home))
}

// OpenAt opens the vault database at path
func OpenAt(path string) (*Vault, error) {
	st, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	return &Vault{st: st}, nil
}

// Close closes the vault
func (v *Vault) Close() error { return v.st.Close() }

// HasUsers reports whether `cloak setup` has been run
func (v *Vault) HasUsers() (bool, error) {
	var n int
	if err := v.st.DB.QueryRow("SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// Usernames lists all usernames (used for prompt defaults)
func (v *Vault) Usernames() ([]string, error) {
	rows, err := v.st.DB.Query("SELECT username FROM users ORDER BY username")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ValidatePassword enforces the minimum password policy
func ValidatePassword(pw string) error {
	if len(pw) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	return nil
}

// CreateFirstAdmin creates the initial admin user. It fails if any user exists.
func (v *Vault) CreateFirstAdmin(username, password string) (*Session, error) {
	has, err := v.HasUsers()
	if err != nil {
		return nil, err
	}
	if has {
		return nil, fmt.Errorf("cloak is already set up; ask an admin to run `cloak user add`")
	}
	if _, err := v.createUser(username, password, true); err != nil {
		return nil, err
	}
	s, err := v.Authenticate(username, password)
	if err != nil {
		return nil, err
	}
	s.audit("user_create", "", "", "", "first admin")
	return s, nil
}

func privateKeyAD(userID string) []byte {
	return []byte("cloak:user-private-key:v1\x00" + userID)
}

func (v *Vault) createUser(username, password string, admin bool) (*User, error) {
	username = strings.TrimSpace(username)
	if !usernameRe.MatchString(username) {
		return nil, fmt.Errorf("invalid username %q: use 2-32 letters, digits, '.', '_' or '-'", username)
	}
	if err := ValidatePassword(password); err != nil {
		return nil, err
	}
	kp, err := crypto.NewKeyPair()
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(kp.Private[:])

	id := ulid.New()
	salt, err := crypto.RandomBytes(crypto.SaltSize)
	if err != nil {
		return nil, err
	}
	params := crypto.DefaultKDF
	kek, err := crypto.DeriveKey(password, salt, params)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(kek)
	wrapped, err := crypto.Seal(kek, kp.Private[:], privateKeyAD(id))
	if err != nil {
		return nil, err
	}
	now := store.Now()
	_, err = v.st.DB.Exec(`INSERT INTO users (id, username, is_admin, kdf_salt, kdf_time, kdf_memory_kib, kdf_threads,
		public_key, wrapped_private_key, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		id, username, admin, salt, params.Time, params.MemoryKiB, params.Threads, kp.Public[:], wrapped, now, now)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("user %q already exists", username)
		}
		return nil, fmt.Errorf("failed to create user: %w", err)
	}
	return &User{ID: id, Username: username, IsAdmin: admin, PublicKey: kp.Public}, nil
}

type userRow struct {
	User
	salt    []byte
	params  crypto.KDFParams
	wrapped []byte
}

const userCols = `id, username, is_admin, kdf_salt, kdf_time, kdf_memory_kib, kdf_threads, public_key, wrapped_private_key, created_at`

func scanUser(sc interface{ Scan(...any) error }) (*userRow, error) {
	var r userRow
	var pub []byte
	var created string
	if err := sc.Scan(&r.ID, &r.Username, &r.IsAdmin, &r.salt, &r.params.Time, &r.params.MemoryKiB,
		&r.params.Threads, &pub, &r.wrapped, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	k, err := crypto.To32(pub)
	if err != nil {
		return nil, fmt.Errorf("corrupt public key for %s: %w", r.Username, err)
	}
	r.PublicKey = k
	r.CreatedAt = store.ParseTime(created)
	return &r, nil
}

func (v *Vault) userByName(username string) (*userRow, error) {
	return scanUser(v.st.DB.QueryRow("SELECT "+userCols+" FROM users WHERE username = ?", strings.TrimSpace(username)))
}

func (v *Vault) userByID(id string) (*userRow, error) {
	return scanUser(v.st.DB.QueryRow("SELECT "+userCols+" FROM users WHERE id = ?", id))
}

// Authenticate verifies a username/password by unwrapping the user's private
// key. There is no separate password hash: the AEAD tag is the check.
func (v *Vault) Authenticate(username, password string) (*Session, error) {
	r, err := v.userByName(username)
	if errors.Is(err, store.ErrNotFound) {
		// Spend comparable time so unknown usernames aren't obvious
		_, _ = crypto.DeriveKey(password, make([]byte, crypto.SaltSize), crypto.DefaultKDF)
		v.auditRaw("", username, "login_failed", "", "", "", "unknown user")
		return nil, ErrBadCredentials
	}
	if err != nil {
		return nil, err
	}
	kek, err := crypto.DeriveKey(password, r.salt, r.params)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(kek)
	privBytes, err := crypto.Open(kek, r.wrapped, privateKeyAD(r.ID))
	if err != nil {
		v.auditRaw(r.ID, r.Username, "login_failed", "", "", "", "wrong password")
		return nil, ErrBadCredentials
	}
	return v.newSession(&r.User, privBytes)
}

// Resume rebuilds a session from a private key cached by the unlock agent
func (v *Vault) Resume(userID string, priv []byte) (*Session, error) {
	r, err := v.userByID(userID)
	if err != nil {
		return nil, fmt.Errorf("cached session is for a user that no longer exists: %w", err)
	}
	return v.newSession(&r.User, append([]byte(nil), priv...))
}

func (v *Vault) newSession(u *User, priv []byte) (*Session, error) {
	k, err := crypto.To32(priv)
	crypto.Zero(priv)
	if err != nil {
		return nil, err
	}
	pub, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil || string(pub) != string(u.PublicKey[:]) {
		return nil, fmt.Errorf("private key does not match user %s", u.Username)
	}
	return &Session{User: *u, v: v, priv: k}, nil
}

// PrivateKey returns a copy of the session's private key (for the agent)
func (s *Session) PrivateKey() []byte { return append([]byte(nil), s.priv[:]...) }

// Close wipes the session's key material
func (s *Session) Close() { crypto.Zero(s.priv[:]) }

// Vault returns the vault this session belongs to
func (s *Session) Vault() *Vault { return s.v }

// Users lists every user (admins only)
func (s *Session) Users() ([]User, error) {
	if !s.IsAdmin {
		return nil, fmt.Errorf("%w: only admins can list users", ErrForbidden)
	}
	rows, err := s.v.st.DB.Query("SELECT " + userCols + " FROM users ORDER BY username")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		r, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r.User)
	}
	return out, rows.Err()
}

// AddUser creates a user (admins only)
func (s *Session) AddUser(username, password string, admin bool) (*User, error) {
	if !s.IsAdmin {
		return nil, fmt.Errorf("%w: only admins can add users", ErrForbidden)
	}
	u, err := s.v.createUser(username, password, admin)
	if err != nil {
		return nil, err
	}
	s.audit("user_create", "", "", "", u.Username)
	return u, nil
}

// RemoveUser deletes a user and their access (admins only). It refuses when
// the user is the only owner of a project, since nobody could manage it after.
func (s *Session) RemoveUser(username string) error {
	if !s.IsAdmin {
		return fmt.Errorf("%w: only admins can remove users", ErrForbidden)
	}
	r, err := s.v.userByName(username)
	if err != nil {
		return fmt.Errorf("user %q: %w", username, err)
	}
	if r.ID == s.ID {
		return fmt.Errorf("you cannot remove yourself")
	}
	var sole string
	err = s.v.st.DB.QueryRow(`SELECT p.name FROM projects p JOIN project_access a ON a.project_id = p.id
		WHERE a.user_id = ? AND a.role = 'owner' AND p.kind = 'project'
		AND (SELECT COUNT(*) FROM project_access b WHERE b.project_id = p.id AND b.role = 'owner') = 1 LIMIT 1`, r.ID).Scan(&sole)
	if err == nil {
		return fmt.Errorf("%s is the only owner of project %q; grant another owner first", r.Username, sole)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// projects.created_by must keep pointing at an existing user
	if _, err := s.v.st.DB.Exec("UPDATE projects SET created_by = ? WHERE kind = 'project' AND created_by = ?", s.ID, r.ID); err != nil {
		return err
	}
	if _, err := s.v.st.DB.Exec("DELETE FROM projects WHERE kind = 'global' AND created_by = ?", r.ID); err != nil {
		return fmt.Errorf("failed to remove the user's globals: %w", err)
	}
	if _, err := s.v.st.DB.Exec("DELETE FROM users WHERE id = ?", r.ID); err != nil {
		return fmt.Errorf("failed to remove user: %w", err)
	}
	s.audit("user_delete", "", "", "", r.Username)
	return nil
}

// ChangePassword re-wraps the session user's private key under a new password
func (s *Session) ChangePassword(newPassword string) error {
	if err := ValidatePassword(newPassword); err != nil {
		return err
	}
	salt, err := crypto.RandomBytes(crypto.SaltSize)
	if err != nil {
		return err
	}
	params := crypto.DefaultKDF
	kek, err := crypto.DeriveKey(newPassword, salt, params)
	if err != nil {
		return err
	}
	defer crypto.Zero(kek)
	wrapped, err := crypto.Seal(kek, s.priv[:], privateKeyAD(s.ID))
	if err != nil {
		return err
	}
	_, err = s.v.st.DB.Exec(`UPDATE users SET kdf_salt=?, kdf_time=?, kdf_memory_kib=?, kdf_threads=?, wrapped_private_key=?, updated_at=? WHERE id=?`,
		salt, params.Time, params.MemoryKiB, params.Threads, wrapped, store.Now(), s.ID)
	if err != nil {
		return fmt.Errorf("failed to change password: %w", err)
	}
	s.audit("password_change", "", "", "", "")
	return nil
}
