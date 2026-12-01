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

// rowAD is valueAD, extended for links so flipping a row's is_link flag
// also fails to decrypt
func rowAD(projectID, env, key string, link bool) []byte {
	ad := valueAD(projectID, env, key)
	if link {
		ad = append(ad, "\x00link"...)
	}
	return ad
}

// Link points a value at another value, possibly in another project or in
// the user's globals. Reading the linked value always reads the target, so
// changing the target changes it everywhere.
type Link struct {
	ProjectID string
	Env       string
	Key       string

	// Filled in for display when the target is accessible
	ProjectName string
	Global      bool
}

func (l Link) encode() []byte {
	return []byte(l.ProjectID + "\x00" + l.Env + "\x00" + l.Key)
}

func decodeLink(b []byte) (Link, error) {
	parts := strings.Split(string(b), "\x00")
	if len(parts) != 3 {
		return Link{}, errors.New("corrupt link")
	}
	return Link{ProjectID: parts[0], Env: parts[1], Key: parts[2]}, nil
}

// String renders the link target, e.g. "globals/GITHUB_TOKEN" or "api/dev/DB_URL"
func (l Link) String() string {
	switch {
	case l.Global:
		return "globals/" + l.Key
	case l.ProjectName != "":
		return l.ProjectName + "/" + l.Env + "/" + l.Key
	default:
		return l.ProjectID + "/" + l.Env + "/" + l.Key
	}
}

// maxLinkDepth stops link chains (and cycles) from going on forever
const maxLinkDepth = 8

// KeyInfo describes a stored value without revealing it
type KeyInfo struct {
	Key       string
	UpdatedAt time.Time
	UpdatedBy string
	Link      *Link // non-nil for linked values
}

// HistoryEntry is one change to a value
type HistoryEntry struct {
	Action    string // set | unset
	Value     string // empty for unset and links
	Link      *Link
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
	rows := map[string]row{}
	for k, v := range values {
		rows[k] = row{plaintext: []byte(v)}
	}
	if auditAction == "" {
		auditAction = "set"
	}
	return s.writeRows(p, env, rows, auditAction)
}

// SetLink makes key a link to another value (editors and owners)
func (s *Session) SetLink(p *Project, env, key string, target Link) error {
	if target.ProjectID == p.ID && target.Env == env && target.Key == key {
		return errors.New("a value can't link to itself")
	}
	tp, err := s.ProjectByID(target.ProjectID)
	if err != nil {
		return err
	}
	// Resolve now so broken targets and cycles are caught when linking
	if _, err := s.valuesDepth(tp, target.Env, []string{target.Key}, 1, map[string]bool{p.ID + "\x00" + env + "\x00" + key: true}); err != nil {
		return err
	}
	if exists, err := s.hasKey(tp, target.Env, target.Key); err != nil {
		return err
	} else if !exists {
		return fmt.Errorf("%s is not set in %s/%s", target.Key, tp.Name, target.Env)
	}
	target.ProjectName, target.Global = tp.Name, tp.Global
	if err := s.writeRows(p, env, map[string]row{key: {plaintext: target.encode(), link: true}}, "link"); err != nil {
		return err
	}
	s.audit("link", p.ID, env, key, "→ "+target.String())
	return nil
}

type row struct {
	plaintext []byte
	link      bool
}

func (s *Session) writeRows(p *Project, env string, rows map[string]row, auditAction string) error {
	if !p.Role.CanWrite() {
		return fmt.Errorf("%w: you are a %s of %s; editors and owners can change values", ErrForbidden, p.Role, p.Name)
	}
	keys := make([]string, 0, len(rows))
	for k := range rows {
		if err := ValidateKey(k); err != nil {
			return err
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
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
	for _, k := range keys {
		r := rows[k]
		ct, err := crypto.Seal(dek, r.plaintext, rowAD(p.ID, env, k, r.link))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO env_values (id, environment_id, key, ciphertext, key_version, updated_by, created_at, updated_at, is_link)
			VALUES (?,?,?,?,?,?,?,?,?)
			ON CONFLICT (environment_id, key) DO UPDATE SET ciphertext = excluded.ciphertext, is_link = excluded.is_link,
			key_version = excluded.key_version, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			ulid.New(), envID, k, ct, p.KeyVersion, s.Username, now, now, r.link); err != nil {
			return fmt.Errorf("failed to store %s: %w", k, err)
		}
		if _, err := tx.Exec(`INSERT INTO env_value_history (id, environment_id, key, action, ciphertext, key_version, changed_by, changed_at, is_link)
			VALUES (?,?,?,'set',?,?,?,?,?)`, ulid.New(), envID, k, ct, p.KeyVersion, s.Username, now, r.link); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if auditAction == "link" {
		return nil // SetLink writes a more useful entry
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

// Keys lists the keys in an environment. Values are never decrypted; link
// targets are, so they can be shown.
func (s *Session) Keys(p *Project, env string) ([]KeyInfo, error) {
	rows, err := s.v.st.DB.Query(`SELECT v.key, v.updated_at, COALESCE(v.updated_by, ''), v.is_link, v.ciphertext FROM env_values v
		JOIN environments e ON e.id = v.environment_id WHERE e.project_id = ? AND e.name = ? ORDER BY v.key`, p.ID, env)
	if err != nil {
		return nil, err
	}
	type item struct {
		info KeyInfo
		link bool
		ct   []byte
	}
	var items []item
	for rows.Next() {
		var it item
		var at string
		if err := rows.Scan(&it.info.Key, &at, &it.info.UpdatedBy, &it.link, &it.ct); err != nil {
			rows.Close()
			return nil, err
		}
		it.info.UpdatedAt = store.ParseTime(at)
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var dek []byte
	defer func() { crypto.Zero(dek) }()
	out := make([]KeyInfo, 0, len(items))
	for _, it := range items {
		if it.link {
			if dek == nil {
				if dek, err = s.dek(p); err != nil {
					return nil, err
				}
			}
			l, err := s.openLink(dek, p, env, it.info.Key, it.ct)
			if err != nil {
				return nil, err
			}
			it.info.Link = &l
		}
		out = append(out, it.info)
	}
	return out, nil
}

func (s *Session) openLink(dek []byte, p *Project, env, key string, ct []byte) (Link, error) {
	pt, err := crypto.Open(dek, ct, rowAD(p.ID, env, key, true))
	if err != nil {
		return Link{}, fmt.Errorf("link %s/%s failed its integrity check (the vault file was modified?): %w", env, key, err)
	}
	l, err := decodeLink(pt)
	if err != nil {
		return Link{}, err
	}
	if tp, err := s.ProjectByID(l.ProjectID); err == nil {
		l.ProjectName, l.Global = tp.Name, tp.Global
	}
	return l, nil
}

func (s *Session) hasKey(p *Project, env, key string) (bool, error) {
	var n int
	err := s.v.st.DB.QueryRow(`SELECT COUNT(*) FROM env_values v JOIN environments e ON e.id = v.environment_id
		WHERE e.project_id = ? AND e.name = ? AND v.key = ?`, p.ID, env, key).Scan(&n)
	return n > 0, err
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
	return s.valuesDepth(p, env, only, 0, map[string]bool{})
}

// valuesDepth decrypts values, following links. seen holds the link chain
// so far, to report cycles.
func (s *Session) valuesDepth(p *Project, env string, only []string, depth int, seen map[string]bool) (map[string]string, error) {
	if depth > maxLinkDepth {
		return nil, errors.New("too many nested links")
	}
	dek, err := s.dek(p)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(dek)
	rows, err := s.v.st.DB.Query(`SELECT v.key, v.ciphertext, v.is_link FROM env_values v
		JOIN environments e ON e.id = v.environment_id WHERE e.project_id = ? AND e.name = ?`, p.ID, env)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, k := range only {
		want[k] = true
	}
	type item struct {
		key  string
		ct   []byte
		link bool
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.key, &it.ct, &it.link); err != nil {
			rows.Close()
			return nil, err
		}
		if len(want) == 0 || want[it.key] {
			items = append(items, it)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := map[string]string{}
	for _, it := range items {
		if !it.link {
			pt, err := crypto.Open(dek, it.ct, rowAD(p.ID, env, it.key, false))
			if err != nil {
				return nil, fmt.Errorf("value %s/%s failed its integrity check (the vault file was modified?): %w", env, it.key, err)
			}
			out[it.key] = string(pt)
			continue
		}
		l, err := s.openLink(dek, p, env, it.key, it.ct)
		if err != nil {
			return nil, err
		}
		id := l.ProjectID + "\x00" + l.Env + "\x00" + l.Key
		if seen[id] {
			return nil, fmt.Errorf("%s/%s links in a circle back to %s", env, it.key, l)
		}
		tp, err := s.ProjectByID(l.ProjectID)
		if err != nil {
			return nil, fmt.Errorf("%s/%s is linked to %s: %w", env, it.key, l, err)
		}
		next := map[string]bool{id: true}
		for k := range seen {
			next[k] = true
		}
		vals, err := s.valuesDepth(tp, l.Env, []string{l.Key}, depth+1, next)
		if err != nil {
			return nil, err
		}
		v, ok := vals[l.Key]
		if !ok {
			return nil, fmt.Errorf("%s/%s is linked to %s, which is no longer set", env, it.key, l)
		}
		out[it.key] = v
	}
	return out, nil
}

// History returns every change to a key, newest first, with values decrypted
func (s *Session) History(p *Project, env, key string) ([]HistoryEntry, error) {
	dek, err := s.dek(p)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(dek)
	rows, err := s.v.st.DB.Query(`SELECT h.action, h.ciphertext, h.is_link, h.changed_at, COALESCE(h.changed_by, '') FROM env_value_history h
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
		var link bool
		if err := rows.Scan(&h.Action, &ct, &link, &at, &h.ChangedBy); err != nil {
			return nil, err
		}
		if ct != nil {
			pt, err := crypto.Open(dek, ct, rowAD(p.ID, env, key, link))
			if err != nil {
				return nil, fmt.Errorf("history entry failed its integrity check: %w", err)
			}
			if link {
				l, err := decodeLink(pt)
				if err != nil {
					return nil, err
				}
				if tp, err := s.ProjectByID(l.ProjectID); err == nil {
					l.ProjectName, l.Global = tp.Name, tp.Global
				}
				h.Link = &l
			} else {
				h.Value = string(pt)
			}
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

// Exists reports whether key has a value, following links (without
// decrypting values). A broken link returns an error describing it.
func (s *Session) Exists(p *Project, env, key string) (bool, error) {
	return s.existsDepth(p, env, key, 0)
}

func (s *Session) existsDepth(p *Project, env, key string, depth int) (bool, error) {
	if depth > maxLinkDepth {
		return false, errors.New("too many nested links")
	}
	var ct []byte
	var link bool
	err := s.v.st.DB.QueryRow(`SELECT v.ciphertext, v.is_link FROM env_values v JOIN environments e ON e.id = v.environment_id
		WHERE e.project_id = ? AND e.name = ? AND v.key = ?`, p.ID, env, key).Scan(&ct, &link)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil || !link {
		return err == nil, err
	}
	dek, err := s.dek(p)
	if err != nil {
		return false, err
	}
	defer crypto.Zero(dek)
	l, err := s.openLink(dek, p, env, key, ct)
	if err != nil {
		return false, err
	}
	tp, err := s.ProjectByID(l.ProjectID)
	if err != nil {
		return false, fmt.Errorf("linked to %s: %w", l, err)
	}
	ok, err := s.existsDepth(tp, l.Env, l.Key, depth+1)
	if err == nil && !ok {
		return false, fmt.Errorf("linked to %s, which is no longer set", l)
	}
	return ok, err
}
