// Package store owns cloak's SQLite database: schema, migrations and row
// access. It never sees plaintext secrets or unwrapped keys; encryption and
// access control live in internal/vault.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no cgo, easy cross-compiles)
)

// ErrNotFound is returned when a row does not exist
var ErrNotFound = errors.New("not found")

// Store wraps the vault database
type Store struct {
	DB *sql.DB
}

// migrations are applied in order; PRAGMA user_version records progress
var migrations = []string{
	`
CREATE TABLE users (
	id                  TEXT PRIMARY KEY,
	username            TEXT NOT NULL UNIQUE COLLATE NOCASE,
	is_admin            INTEGER NOT NULL DEFAULT 0,
	kdf_salt            BLOB NOT NULL,
	kdf_time            INTEGER NOT NULL,
	kdf_memory_kib      INTEGER NOT NULL,
	kdf_threads         INTEGER NOT NULL,
	public_key          BLOB NOT NULL,
	wrapped_private_key BLOB NOT NULL,
	created_at          TEXT NOT NULL,
	updated_at          TEXT NOT NULL
);

CREATE TABLE projects (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	slug       TEXT NOT NULL UNIQUE,
	created_by TEXT NOT NULL REFERENCES users(id),
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE project_access (
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	role       TEXT NOT NULL CHECK (role IN ('owner', 'editor', 'viewer')),
	granted_by TEXT,
	created_at TEXT NOT NULL,
	PRIMARY KEY (project_id, user_id)
);

CREATE TABLE project_keys (
	project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	key_version INTEGER NOT NULL,
	wrapped_dek BLOB NOT NULL,
	PRIMARY KEY (project_id, user_id)
);

CREATE TABLE environments (
	id         TEXT PRIMARY KEY,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	name       TEXT NOT NULL,
	created_at TEXT NOT NULL,
	UNIQUE (project_id, name)
);

CREATE TABLE env_values (
	id             TEXT PRIMARY KEY,
	environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
	key            TEXT NOT NULL,
	ciphertext     BLOB NOT NULL,
	key_version    INTEGER NOT NULL,
	updated_by     TEXT,
	created_at     TEXT NOT NULL,
	updated_at     TEXT NOT NULL,
	UNIQUE (environment_id, key)
);

CREATE TABLE env_value_history (
	id             TEXT PRIMARY KEY,
	environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
	key            TEXT NOT NULL,
	action         TEXT NOT NULL CHECK (action IN ('set', 'unset')),
	ciphertext     BLOB,
	key_version    INTEGER NOT NULL,
	changed_by     TEXT,
	changed_at     TEXT NOT NULL
);
CREATE INDEX idx_history_key ON env_value_history (environment_id, key, changed_at);

CREATE TABLE audit_log (
	id          TEXT PRIMARY KEY,
	at          TEXT NOT NULL,
	user_id     TEXT,
	username    TEXT,
	action      TEXT NOT NULL,
	project_id  TEXT,
	environment TEXT,
	key         TEXT,
	detail      TEXT
);
CREATE INDEX idx_audit_at ON audit_log (at);
`,
	// v0.2: per-user global values and linked values
	`
ALTER TABLE projects ADD COLUMN kind TEXT NOT NULL DEFAULT 'project';
ALTER TABLE env_values ADD COLUMN is_link INTEGER NOT NULL DEFAULT 0;
ALTER TABLE env_value_history ADD COLUMN is_link INTEGER NOT NULL DEFAULT 0;
`,
}

// Open opens (creating if needed) the database at path with 0600 permissions
func Open(path string) (*Store, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("failed to create database: %w", err)
		}
		f.Close()
	}
	_ = os.Chmod(path, 0o600)

	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(DELETE)&_pragma=secure_delete(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}
	db.SetMaxOpenConns(1)
	s := &Store{DB: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database
func (s *Store) Close() error { return s.DB.Close() }

func (s *Store) migrate() error {
	var version int
	if err := s.DB.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("failed to read schema version: %w", err)
	}
	if version > len(migrations) {
		return fmt.Errorf("database schema v%d is newer than this cloak supports (v%d); upgrade cloak", version, len(migrations))
	}
	for i := version; i < len(migrations); i++ {
		tx, err := s.DB.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d failed: %w", i+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Now returns the timestamp format stored in the database
func Now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

// ParseTime parses a stored timestamp (zero time on error)
func ParseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}
