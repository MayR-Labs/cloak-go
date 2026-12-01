package vault

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/MayR-Labs/cloak-go/internal/crypto"
	"github.com/MayR-Labs/cloak-go/internal/store"
	"github.com/MayR-Labs/cloak-go/internal/ulid"
)

// Role is a user's role in a project
type Role string

// Roles, from most to least privileged
const (
	RoleOwner  Role = "owner"
	RoleEditor Role = "editor"
	RoleViewer Role = "viewer"
)

// ParseRole validates a role name
func ParseRole(s string) (Role, error) {
	switch r := Role(strings.ToLower(strings.TrimSpace(s))); r {
	case RoleOwner, RoleEditor, RoleViewer:
		return r, nil
	}
	return "", fmt.Errorf("invalid role %q (owner, editor or viewer)", s)
}

// CanWrite reports whether the role may change values
func (r Role) CanWrite() bool { return r == RoleOwner || r == RoleEditor }

// CanManage reports whether the role may manage members and delete the project
func (r Role) CanManage() bool { return r == RoleOwner }

// Project is a project the session user can access
type Project struct {
	ID         string
	Name       string
	Slug       string
	Role       Role
	KeyVersion int
	CreatedAt  time.Time
	Global     bool // the user's private store of global values
}

// Project kinds
const (
	kindProject = "project"
	kindGlobal  = "global"
)

// GlobalEnv is the single environment global values live in
const GlobalEnv = "global"

// Member is a user with access to a project
type Member struct {
	Username string
	Role     Role
	Since    time.Time
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

// Slugify turns a project name into a slug
func Slugify(name string) string {
	s := strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if s == "" {
		s = "project"
	}
	return s
}

func (s *Session) uniqueSlug(tx *sql.Tx, name string) (string, error) {
	base := Slugify(name)
	slug := base
	for i := 2; ; i++ {
		var n int
		if err := tx.QueryRow("SELECT COUNT(*) FROM projects WHERE slug = ?", slug).Scan(&n); err != nil {
			return "", err
		}
		if n == 0 {
			return slug, nil
		}
		slug = fmt.Sprintf("%s-%d", base, i)
	}
}

// CreateProject creates a project owned by the session user. id is normally
// the ULID from .cloak.yaml; pass "" to generate one.
func (s *Session) CreateProject(id, name string) (*Project, error) {
	return s.createProject(id, name, kindProject)
}

func (s *Session) createProject(id, name, kind string) (*Project, error) {
	if id == "" {
		id = ulid.New()
	}
	if !ulid.Valid(id) {
		return nil, fmt.Errorf("invalid project id %q", id)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("project name cannot be empty")
	}
	dek, err := crypto.NewKey()
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(dek)
	wrapped, err := crypto.SealTo(s.PublicKey, dek)
	if err != nil {
		return nil, err
	}

	tx, err := s.v.st.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRow("SELECT COUNT(*) FROM projects WHERE id = ?", id).Scan(&exists); err != nil {
		return nil, err
	}
	if exists > 0 {
		return nil, fmt.Errorf("project %s already exists in this vault", id)
	}
	slug := "~global-" + s.ID // never typed, never matches Slugify output
	if kind == kindProject {
		if slug, err = s.uniqueSlug(tx, name); err != nil {
			return nil, err
		}
	}
	now := store.Now()
	if _, err := tx.Exec("INSERT INTO projects (id, name, slug, created_by, created_at, updated_at, kind) VALUES (?,?,?,?,?,?,?)",
		id, name, slug, s.ID, now, now, kind); err != nil {
		return nil, fmt.Errorf("failed to create project: %w", err)
	}
	if _, err := tx.Exec("INSERT INTO project_access (project_id, user_id, role, granted_by, created_at) VALUES (?,?,?,?,?)",
		id, s.ID, RoleOwner, s.ID, now); err != nil {
		return nil, err
	}
	if _, err := tx.Exec("INSERT INTO project_keys (project_id, user_id, key_version, wrapped_dek) VALUES (?,?,1,?)",
		id, s.ID, wrapped); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if kind == kindProject {
		s.audit("project_create", id, "", "", name)
	}
	return &Project{ID: id, Name: name, Slug: slug, Role: RoleOwner, KeyVersion: 1, CreatedAt: store.ParseTime(now), Global: kind == kindGlobal}, nil
}

// Globals returns the session user's store of global values, creating it on
// first use. Globals are per user and have a single environment (GlobalEnv).
func (s *Session) Globals() (*Project, error) {
	p, err := scanProject(s.v.st.DB.QueryRow(projectSelect+" AND p.kind = 'global' AND p.created_by = ?", s.ID, s.ID))
	if err == nil {
		return p, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return s.createProject("", "Globals", kindGlobal)
}

// ProjectByID finds any accessible project, including the user's globals
func (s *Session) ProjectByID(id string) (*Project, error) {
	p, err := scanProject(s.v.st.DB.QueryRow(projectSelect+" AND p.id = ?", s.ID, id))
	if errors.Is(err, sql.ErrNoRows) {
		exists, _ := s.v.ProjectExists(id)
		if exists {
			return nil, fmt.Errorf("%w: you have no access to project %s", ErrForbidden, id)
		}
		return nil, fmt.Errorf("project %s no longer exists", id)
	}
	return p, err
}

const projectSelect = `SELECT p.id, p.name, p.slug, a.role, k.key_version, p.created_at, p.kind
	FROM projects p
	JOIN project_access a ON a.project_id = p.id AND a.user_id = ?
	JOIN project_keys k ON k.project_id = p.id AND k.user_id = a.user_id
	WHERE 1=1`

func scanProject(sc interface{ Scan(...any) error }) (*Project, error) {
	var p Project
	var created, kind string
	if err := sc.Scan(&p.ID, &p.Name, &p.Slug, &p.Role, &p.KeyVersion, &created, &kind); err != nil {
		return nil, err
	}
	p.CreatedAt = store.ParseTime(created)
	p.Global = kind == kindGlobal
	return &p, nil
}

// Projects lists projects the session user can access
func (s *Session) Projects() ([]Project, error) {
	rows, err := s.v.st.DB.Query(projectSelect+" AND p.kind = 'project' ORDER BY p.name, p.slug", s.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// ProjectExists reports whether a project id exists at all (accessible or not)
func (v *Vault) ProjectExists(id string) (bool, error) {
	var n int
	err := v.st.DB.QueryRow("SELECT COUNT(*) FROM projects WHERE id = ?", id).Scan(&n)
	return n > 0, err
}

// Project finds an accessible project by id, slug or (unique) name
func (s *Session) Project(ref string) (*Project, error) {
	ref = strings.TrimSpace(strings.TrimPrefix(ref, "@"))
	for _, q := range []string{" AND p.kind = 'project' AND p.id = ?", " AND p.kind = 'project' AND p.slug = ?"} {
		p, err := scanProject(s.v.st.DB.QueryRow(projectSelect+q, s.ID, ref))
		if err == nil {
			return p, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	rows, err := s.v.st.DB.Query(projectSelect+" AND p.kind = 'project' AND p.name = ? COLLATE NOCASE", s.ID, ref)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var found []*Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		found = append(found, p)
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		exists, _ := s.v.ProjectExists(ref)
		if exists {
			return nil, fmt.Errorf("%w: you have no access to project %s; ask an owner to run `cloak access grant %s`", ErrForbidden, ref, s.Username)
		}
		return nil, fmt.Errorf("project %q not found", ref)
	default:
		return nil, fmt.Errorf("several projects are named %q; use the slug or id instead (`cloak project list`)", ref)
	}
}

// dek unwraps the project's data encryption key for the session user
func (s *Session) dek(p *Project) ([]byte, error) {
	var wrapped []byte
	err := s.v.st.DB.QueryRow("SELECT wrapped_dek FROM project_keys WHERE project_id = ? AND user_id = ?", p.ID, s.ID).Scan(&wrapped)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: no key for project %s", ErrForbidden, p.Name)
	}
	if err != nil {
		return nil, err
	}
	dek, err := crypto.OpenSealed(s.PublicKey, s.priv, wrapped)
	if err != nil {
		return nil, fmt.Errorf("cannot unwrap the key for project %s (was the vault modified?): %w", p.Name, err)
	}
	return dek, nil
}

// DeleteProject deletes a project and every value in it (owners only)
func (s *Session) DeleteProject(p *Project) error {
	if !p.Role.CanManage() {
		return fmt.Errorf("%w: only owners can delete a project", ErrForbidden)
	}
	if _, err := s.v.st.DB.Exec("DELETE FROM projects WHERE id = ?", p.ID); err != nil {
		return fmt.Errorf("failed to delete project: %w", err)
	}
	s.audit("project_delete", p.ID, "", "", p.Name)
	return nil
}

// RenameProject changes a project's display name (owners only); the slug is kept
func (s *Session) RenameProject(p *Project, name string) error {
	if !p.Role.CanManage() {
		return fmt.Errorf("%w: only owners can rename a project", ErrForbidden)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("project name cannot be empty")
	}
	_, err := s.v.st.DB.Exec("UPDATE projects SET name = ?, updated_at = ? WHERE id = ?", name, store.Now(), p.ID)
	if err == nil {
		s.audit("project_rename", p.ID, "", "", name)
		p.Name = name
	}
	return err
}

// Members lists who can access a project
func (s *Session) Members(p *Project) ([]Member, error) {
	rows, err := s.v.st.DB.Query(`SELECT u.username, a.role, a.created_at FROM project_access a
		JOIN users u ON u.id = a.user_id WHERE a.project_id = ? ORDER BY a.role, u.username`, p.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Member
	for rows.Next() {
		var m Member
		var since string
		if err := rows.Scan(&m.Username, &m.Role, &since); err != nil {
			return nil, err
		}
		m.Since = store.ParseTime(since)
		out = append(out, m)
	}
	return out, rows.Err()
}

// Grant gives a user access to a project, or changes their role (owners only)
func (s *Session) Grant(p *Project, username string, role Role) error {
	if !p.Role.CanManage() {
		return fmt.Errorf("%w: only owners can grant access", ErrForbidden)
	}
	u, err := s.v.userByName(username)
	if err != nil {
		return fmt.Errorf("user %q: %w", username, err)
	}
	if u.ID == s.ID && role != RoleOwner {
		if err := s.ensureAnotherOwner(p, u.ID); err != nil {
			return err
		}
	}
	dek, err := s.dek(p)
	if err != nil {
		return err
	}
	defer crypto.Zero(dek)
	wrapped, err := crypto.SealTo(u.PublicKey, dek)
	if err != nil {
		return err
	}
	tx, err := s.v.st.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO project_access (project_id, user_id, role, granted_by, created_at) VALUES (?,?,?,?,?)
		ON CONFLICT (project_id, user_id) DO UPDATE SET role = excluded.role, granted_by = excluded.granted_by`,
		p.ID, u.ID, role, s.ID, store.Now()); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO project_keys (project_id, user_id, key_version, wrapped_dek) VALUES (?,?,?,?)
		ON CONFLICT (project_id, user_id) DO UPDATE SET key_version = excluded.key_version, wrapped_dek = excluded.wrapped_dek`,
		p.ID, u.ID, p.KeyVersion, wrapped); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.audit("grant", p.ID, "", "", fmt.Sprintf("%s as %s", u.Username, role))
	return nil
}

func (s *Session) ensureAnotherOwner(p *Project, userID string) error {
	var n int
	if err := s.v.st.DB.QueryRow("SELECT COUNT(*) FROM project_access WHERE project_id = ? AND role = 'owner' AND user_id != ?",
		p.ID, userID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("a project needs at least one owner; grant another owner first")
	}
	return nil
}

// Revoke removes a user's access and rotates the project key so values
// written from now on can't be read with a key they may have kept.
// Values they could already read should be rotated at their source.
func (s *Session) Revoke(p *Project, username string) error {
	if !p.Role.CanManage() {
		return fmt.Errorf("%w: only owners can revoke access", ErrForbidden)
	}
	u, err := s.v.userByName(username)
	if err != nil {
		return fmt.Errorf("user %q: %w", username, err)
	}
	if err := s.ensureAnotherOwner(p, u.ID); err != nil {
		var role Role
		_ = s.v.st.DB.QueryRow("SELECT role FROM project_access WHERE project_id = ? AND user_id = ?", p.ID, u.ID).Scan(&role)
		if role == RoleOwner {
			return err
		}
	}
	res, err := s.v.st.DB.Exec("DELETE FROM project_access WHERE project_id = ? AND user_id = ?", p.ID, u.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%s has no access to %s", u.Username, p.Name)
	}
	if _, err := s.v.st.DB.Exec("DELETE FROM project_keys WHERE project_id = ? AND user_id = ?", p.ID, u.ID); err != nil {
		return err
	}
	s.audit("revoke", p.ID, "", "", u.Username)
	if u.ID == s.ID {
		return nil // can't rotate a key we no longer hold; remaining owners can
	}
	return s.RotateKey(p)
}

// RotateKey generates a new project key, re-encrypts every value and history
// entry with it and re-wraps it for every member (owners only).
func (s *Session) RotateKey(p *Project) error {
	if !p.Role.CanManage() {
		return fmt.Errorf("%w: only owners can rotate the project key", ErrForbidden)
	}
	oldDEK, err := s.dek(p)
	if err != nil {
		return err
	}
	defer crypto.Zero(oldDEK)
	newDEK, err := crypto.NewKey()
	if err != nil {
		return err
	}
	defer crypto.Zero(newDEK)
	newVersion := p.KeyVersion + 1

	tx, err := s.v.st.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, table := range []string{"env_values", "env_value_history"} {
		rows, err := tx.Query(`SELECT t.id, e.name, t.key, t.ciphertext, t.is_link FROM `+table+` t
			JOIN environments e ON e.id = t.environment_id WHERE e.project_id = ? AND t.ciphertext IS NOT NULL`, p.ID)
		if err != nil {
			return err
		}
		type item struct {
			id, env, key string
			ct           []byte
			link         bool
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.env, &it.key, &it.ct, &it.link); err != nil {
				rows.Close()
				return err
			}
			items = append(items, it)
		}
		rows.Close()
		for _, it := range items {
			ad := rowAD(p.ID, it.env, it.key, it.link)
			pt, err := crypto.Open(oldDEK, it.ct, ad)
			if err != nil {
				return fmt.Errorf("cannot decrypt %s/%s during rotation: %w", it.env, it.key, err)
			}
			ct, err := crypto.Seal(newDEK, pt, ad)
			crypto.Zero(pt)
			if err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE "+table+" SET ciphertext = ?, key_version = ? WHERE id = ?", ct, newVersion, it.id); err != nil {
				return err
			}
		}
	}

	rows, err := tx.Query(`SELECT u.id, u.public_key FROM project_access a JOIN users u ON u.id = a.user_id WHERE a.project_id = ?`, p.ID)
	if err != nil {
		return err
	}
	type member struct {
		id  string
		pub []byte
	}
	var members []member
	for rows.Next() {
		var m member
		if err := rows.Scan(&m.id, &m.pub); err != nil {
			rows.Close()
			return err
		}
		members = append(members, m)
	}
	rows.Close()
	if _, err := tx.Exec("DELETE FROM project_keys WHERE project_id = ?", p.ID); err != nil {
		return err
	}
	for _, m := range members {
		pub, err := crypto.To32(m.pub)
		if err != nil {
			return err
		}
		wrapped, err := crypto.SealTo(pub, newDEK)
		if err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO project_keys (project_id, user_id, key_version, wrapped_dek) VALUES (?,?,?,?)",
			p.ID, m.id, newVersion, wrapped); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	p.KeyVersion = newVersion
	s.audit("rotate", p.ID, "", "", fmt.Sprintf("key v%d", newVersion))
	return nil
}
