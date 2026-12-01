package vault

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/MayR-Labs/cloak-go/internal/crypto"
	"github.com/MayR-Labs/cloak-go/internal/store"
	"github.com/MayR-Labs/cloak-go/internal/ulid"
)

var (
	keyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)
	envRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
)

// ValidateKey checks an env var name
func ValidateKey(key string) error {
	if !keyRe.MatchString(key) {
		return fmt.Errorf("invalid key %q: use letters, digits, '_', '.' or '-', not starting with a digit", key)
	}
	return nil
}

// ValidateEnv checks an environment name
func ValidateEnv(env string) error {
	if !envRe.MatchString(env) {
		return fmt.Errorf("invalid environment %q: use lowercase letters, digits, '_' or '-'", env)
	}
	return nil
}

// valueAD binds a ciphertext to its project, environment and key, so a value
// copied or swapped to another row in the database fails to decrypt.
func valueAD(projectID, env, key string) []byte {
	return []byte("cloak:value:v1\x00" + projectID + "\x00" + env + "\x00" + key)
}

// KeyInfo describes a stored value without revealing it
type KeyInfo struct {
	Key       string
	UpdatedAt time.Time
	UpdatedBy string
}

// HistoryEntry is one change to a value
type HistoryEntry struct {
	Action    string // set | unset
	Value     string // empty for unset
	ChangedAt time.Time
	ChangedBy string
}

// Environments lists a project's environments
func (s *Session) Environments(p *Project) ([]string, error) {
	rows, err := s.v.st.DB.Query("SELECT name FROM environments WHERE project_id = ? ORDER BY name", p.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Session) envID(q interface {
	QueryRow(string, ...any) *sql.Row
}, p *Project, env string) (string, error) {
	var id string
	err := q.QueryRow("SELECT id FROM environments WHERE project_id = ? AND name = ?", p.ID, env).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", store.ErrNotFound
	}
	return id, err
}

func (s *Session) ensureEnv(tx *sql.Tx, p *Project, env string) (string, error) {
	if err := ValidateEnv(env); err != nil {
		return "", err
	}
	id, err := s.envID(tx, p, env)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	id = ulid.New()
	_, err = tx.Exec("INSERT INTO environments (id, project_id, name, created_at) VALUES (?,?,?,?)", id, p.ID, env, store.Now())
	return id, err
}

// SetValues stores several values in one transaction (editors and owners)
func (s *Session) SetValues(p *Project, env string, values map[string]string, auditAction string) error {
	if !p.Role.CanWrite() {
		return fmt.Errorf("%w: you are a %s of %s; editors and owners can change values", ErrForbidden, p.Role, p.Name)
	}
	for k := range values {
		if err := ValidateKey(k); err != nil {
			return err
		}
	}
	dek, err := s.dek(p)
	if err != nil {
		return err
	}
	defer crypto.Zero(dek)

	tx, err := s.v.st.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	envID, err := s.ensureEnv(tx, p, env)
	if err != nil {
		return err
	}
	now := store.Now()
	keys := sortedKeys(values)
	for _, k := range keys {
		ct, err := crypto.Seal(dek, []byte(values[k]), valueAD(p.ID, env, k))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO env_values (id, environment_id, key, ciphertext, key_version, updated_by, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?)
			ON CONFLICT (environment_id, key) DO UPDATE SET ciphertext = excluded.ciphertext,
			key_version = excluded.key_version, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			ulid.New(), envID, k, ct, p.KeyVersion, s.Username, now, now); err != nil {
			return fmt.Errorf("failed to store %s: %w", k, err)
		}
		if _, err := tx.Exec(`INSERT INTO env_value_history (id, environment_id, key, action, ciphertext, key_version, changed_by, changed_at)
			VALUES (?,?,?,'set',?,?,?,?)`, ulid.New(), envID, k, ct, p.KeyVersion, s.Username, now); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if auditAction == "" {
		auditAction = "set"
	}
	if len(keys) == 1 {
		s.audit(auditAction, p.ID, env, keys[0], "")
	} else {
		s.audit(auditAction, p.ID, env, "", fmt.Sprintf("%d keys: %s", len(keys), strings.Join(keys, ", ")))
	}
	return nil
}

// SetValue stores one value
func (s *Session) SetValue(p *Project, env, key, value string) error {
	return s.SetValues(p, env, map[string]string{key: value}, "set")
}

// Unset deletes a value (editors and owners). History is kept.
func (s *Session) Unset(p *Project, env, key string) error {
	if !p.Role.CanWrite() {
		return fmt.Errorf("%w: you are a %s of %s; editors and owners can change values", ErrForbidden, p.Role, p.Name)
	}
	tx, err := s.v.st.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	envID, err := s.envID(tx, p, env)
	if err != nil {
		return fmt.Errorf("%s is not set in %s/%s", key, p.Slug, env)
	}
	res, err := tx.Exec("DELETE FROM env_values WHERE environment_id = ? AND key = ?", envID, key)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%s is not set in %s/%s", key, p.Slug, env)
	}
	if _, err := tx.Exec(`INSERT INTO env_value_history (id, environment_id, key, action, ciphertext, key_version, changed_by, changed_at)
		VALUES (?,?,?,'unset',NULL,?,?,?)`, ulid.New(), envID, key, p.KeyVersion, s.Username, store.Now()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.audit("unset", p.ID, env, key, "")
	return nil
}

// Keys lists the keys in an environment without decrypting anything
func (s *Session) Keys(p *Project, env string) ([]KeyInfo, error) {
	rows, err := s.v.st.DB.Query(`SELECT v.key, v.updated_at, COALESCE(v.updated_by, '') FROM env_values v
		JOIN environments e ON e.id = v.environment_id WHERE e.project_id = ? AND e.name = ? ORDER BY v.key`, p.ID, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KeyInfo
	for rows.Next() {
		var k KeyInfo
		var at string
		if err := rows.Scan(&k.Key, &at, &k.UpdatedBy); err != nil {
			return nil, err
		}
		k.UpdatedAt = store.ParseTime(at)
		out = append(out, k)
	}
	return out, rows.Err()
}

// GetValue decrypts one value. reason is recorded in the audit log.
func (s *Session) GetValue(p *Project, env, key, reason string) (string, error) {
	vals, err := s.values(p, env, []string{key})
	if err != nil {
		return "", err
	}
	v, ok := vals[key]
	if !ok {
		return "", fmt.Errorf("%s is not set in %s/%s", key, p.Slug, env)
	}
	s.audit("read", p.ID, env, key, reason)
	return v, nil
}

// Values decrypts every value in an environment (or only keys, when given).
// reason is recorded in the audit log ("run: npm run dev", "export .env.local").
func (s *Session) Values(p *Project, env string, keys []string, reason string) (map[string]string, error) {
	vals, err := s.values(p, env, keys)
	if err != nil {
		return nil, err
	}
	detail := fmt.Sprintf("%d keys", len(vals))
	if reason != "" {
		detail = reason + " (" + detail + ")"
	}
	s.audit("read_many", p.ID, env, "", detail)
	return vals, nil
}

func (s *Session) values(p *Project, env string, only []string) (map[string]string, error) {
	dek, err := s.dek(p)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(dek)
	rows, err := s.v.st.DB.Query(`SELECT v.key, v.ciphertext FROM env_values v
		JOIN environments e ON e.id = v.environment_id WHERE e.project_id = ? AND e.name = ?`, p.ID, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	want := map[string]bool{}
	for _, k := range only {
		want[k] = true
	}
	out := map[string]string{}
	for rows.Next() {
		var k string
		var ct []byte
		if err := rows.Scan(&k, &ct); err != nil {
			return nil, err
		}
		if len(want) > 0 && !want[k] {
			continue
		}
		pt, err := crypto.Open(dek, ct, valueAD(p.ID, env, k))
		if err != nil {
			return nil, fmt.Errorf("value %s/%s failed its integrity check (the vault file was modified?): %w", env, k, err)
		}
		out[k] = string(pt)
	}
	return out, rows.Err()
}

// History returns every change to a key, newest first, with values decrypted
func (s *Session) History(p *Project, env, key string) ([]HistoryEntry, error) {
	dek, err := s.dek(p)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(dek)
	rows, err := s.v.st.DB.Query(`SELECT h.action, h.ciphertext, h.changed_at, COALESCE(h.changed_by, '') FROM env_value_history h
		JOIN environments e ON e.id = h.environment_id WHERE e.project_id = ? AND e.name = ? AND h.key = ?
		ORDER BY h.changed_at DESC, h.id DESC`, p.ID, env, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HistoryEntry
	for rows.Next() {
		var h HistoryEntry
		var ct []byte
		var at string
		if err := rows.Scan(&h.Action, &ct, &at, &h.ChangedBy); err != nil {
			return nil, err
		}
		if ct != nil {
			pt, err := crypto.Open(dek, ct, valueAD(p.ID, env, key))
			if err != nil {
				return nil, fmt.Errorf("history entry failed its integrity check: %w", err)
			}
			h.Value = string(pt)
		}
		h.ChangedAt = store.ParseTime(at)
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.audit("read_history", p.ID, env, key, "")
	return out, nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
