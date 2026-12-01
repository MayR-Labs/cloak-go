package vault

import (
	"fmt"
	"os"
	"time"

	"github.com/MayR-Labs/cloak-go/internal/store"
	"github.com/MayR-Labs/cloak-go/internal/ulid"
)

// AuditEntry is one row of the audit log
type AuditEntry struct {
	At          time.Time
	Username    string
	Action      string
	Project     string
	Environment string
	Key         string
	Detail      string
}

// Audit records an action by the session user
func (s *Session) Audit(action, projectID, env, key, detail string) {
	s.audit(action, projectID, env, key, detail)
}

func (s *Session) audit(action, projectID, env, key, detail string) {
	s.v.auditRaw(s.ID, s.Username, action, projectID, env, key, detail)
}

// auditRaw never fails the calling operation; a broken log is reported on stderr
func (v *Vault) auditRaw(userID, username, action, projectID, env, key, detail string) {
	_, err := v.st.DB.Exec(`INSERT INTO audit_log (id, at, user_id, username, action, project_id, environment, key, detail)
		VALUES (?,?,?,?,?,?,?,?,?)`, ulid.New(), store.Now(), nullable(userID), username, action,
		nullable(projectID), nullable(env), nullable(key), nullable(detail))
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to write audit log: %v\n", err)
	}
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// AuditLog returns recent entries, newest first. Admins see everything;
// other users see their own actions and those on projects they can access.
// projectID filters to one project when non-empty.
func (s *Session) AuditLog(limit int, projectID string) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `SELECT l.at, COALESCE(l.username, ''), l.action, COALESCE(p.name, COALESCE(l.project_id, '')),
		COALESCE(l.environment, ''), COALESCE(l.key, ''), COALESCE(l.detail, '')
		FROM audit_log l LEFT JOIN projects p ON p.id = l.project_id WHERE 1=1`
	var args []any
	if !s.IsAdmin {
		q += ` AND (l.user_id = ? OR l.project_id IN (SELECT project_id FROM project_access WHERE user_id = ?))`
		args = append(args, s.ID, s.ID)
	}
	if projectID != "" {
		q += ` AND l.project_id = ?`
		args = append(args, projectID)
	}
	q += ` ORDER BY l.at DESC, l.id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.v.st.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at string
		if err := rows.Scan(&at, &e.Username, &e.Action, &e.Project, &e.Environment, &e.Key, &e.Detail); err != nil {
			return nil, err
		}
		e.At = store.ParseTime(at)
		out = append(out, e)
	}
	return out, rows.Err()
}
