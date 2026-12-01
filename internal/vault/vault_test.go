package vault

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/MayR-Labs/cloak-go/internal/crypto"
)

func TestMain(m *testing.M) {
	crypto.DefaultKDF = crypto.KDFParams{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
	os.Exit(m.Run())
}

func newVault(t *testing.T) *Vault {
	t.Helper()
	v, err := OpenAt(filepath.Join(t.TempDir(), "cloak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	return v
}

func TestSetupAuthenticateAndValues(t *testing.T) {
	v := newVault(t)
	admin, err := v.CreateFirstAdmin("alice", "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.CreateFirstAdmin("bob", "password123"); err == nil {
		t.Fatal("second setup must fail")
	}
	if _, err := v.Authenticate("alice", "wrong password"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("wrong password: got %v", err)
	}
	if _, err := v.Authenticate("nobody", "whatever1"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("unknown user: got %v", err)
	}

	p, err := admin.CreateProject("", "My App")
	if err != nil {
		t.Fatal(err)
	}
	if p.Slug != "my-app" {
		t.Errorf("slug = %q", p.Slug)
	}
	p2, err := admin.CreateProject("", "my app")
	if err != nil {
		t.Fatal(err)
	}
	if p2.Slug != "my-app-2" {
		t.Errorf("colliding slug = %q, want my-app-2", p2.Slug)
	}

	if err := admin.SetValues(p, "dev", map[string]string{"DB_URL": "postgres://x", "TOKEN": "t0k"}, ""); err != nil {
		t.Fatal(err)
	}
	vals, err := admin.Values(p, "dev", nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if vals["DB_URL"] != "postgres://x" || vals["TOKEN"] != "t0k" {
		t.Fatalf("values = %v", vals)
	}

	// Resume from the cached private key, like the agent does
	again, err := v.Resume(admin.ID, admin.PrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := again.GetValue(p, "dev", "TOKEN", ""); got != "t0k" {
		t.Fatalf("resumed GetValue = %q", got)
	}

	if err := admin.Unset(p, "dev", "TOKEN"); err != nil {
		t.Fatal(err)
	}
	h, err := admin.History(p, "dev", "TOKEN")
	if err != nil || len(h) != 2 || h[0].Action != "unset" || h[1].Value != "t0k" {
		t.Fatalf("history = %+v, %v", h, err)
	}
}

func TestSwappedCiphertextFailsIntegrity(t *testing.T) {
	v := newVault(t)
	s, _ := v.CreateFirstAdmin("alice", "correct horse")
	p, _ := s.CreateProject("", "app")
	if err := s.SetValues(p, "dev", map[string]string{"A": "secret-a", "B": "secret-b"}, ""); err != nil {
		t.Fatal(err)
	}
	// An attacker with file access swaps A's ciphertext into B
	if _, err := v.st.DB.Exec(`UPDATE env_values SET ciphertext = (SELECT ciphertext FROM env_values WHERE key = 'A') WHERE key = 'B'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetValue(p, "dev", "B", ""); err == nil {
		t.Fatal("swapped ciphertext must fail to decrypt")
	}
}

func TestAccessControl(t *testing.T) {
	v := newVault(t)
	alice, _ := v.CreateFirstAdmin("alice", "correct horse")
	if _, err := alice.AddUser("bob", "bob-password", false); err != nil {
		t.Fatal(err)
	}
	bob, err := v.Authenticate("bob", "bob-password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.AddUser("eve", "eve-password", false); !errors.Is(err, ErrForbidden) {
		t.Fatalf("non-admin AddUser: %v", err)
	}

	p, _ := alice.CreateProject("", "api")
	_ = alice.SetValue(p, "dev", "KEY", "v1")

	if _, err := bob.Project(p.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("bob without access: %v", err)
	}
	// Writing an access row directly doesn't help: there is no wrapped key
	if _, err := v.st.DB.Exec(`INSERT INTO project_access (project_id, user_id, role, created_at) VALUES (?, ?, 'owner', 'x')`, p.ID, bob.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Project(p.ID); err == nil {
		t.Fatal("forged access row must not grant access")
	}
	_, _ = v.st.DB.Exec(`DELETE FROM project_access WHERE user_id = ?`, bob.ID)

	if err := alice.Grant(p, "bob", RoleViewer); err != nil {
		t.Fatal(err)
	}
	bp, err := bob.Project("api")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := bob.GetValue(bp, "dev", "KEY", ""); got != "v1" {
		t.Fatalf("viewer read = %q", got)
	}
	if err := bob.SetValue(bp, "dev", "KEY", "x"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer write: %v", err)
	}

	// Revoke rotates the key; alice can still read, bob can't
	if err := alice.Revoke(p, "bob"); err != nil {
		t.Fatal(err)
	}
	if p.KeyVersion != 2 {
		t.Errorf("key version = %d, want 2", p.KeyVersion)
	}
	if got, err := alice.GetValue(p, "dev", "KEY", ""); err != nil || got != "v1" {
		t.Fatalf("after rotation: %q %v", got, err)
	}
	if h, err := alice.History(p, "dev", "KEY"); err != nil || h[0].Value != "v1" {
		t.Fatalf("history after rotation: %v %v", h, err)
	}
	if _, err := bob.Project(p.ID); err == nil {
		t.Fatal("revoked user still has access")
	}
	if err := alice.Revoke(p, "alice"); err == nil {
		t.Fatal("removing the last owner must fail")
	}
}

func TestChangePassword(t *testing.T) {
	v := newVault(t)
	s, _ := v.CreateFirstAdmin("alice", "correct horse")
	if err := s.ChangePassword("battery staple"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Authenticate("alice", "correct horse"); err == nil {
		t.Fatal("old password still works")
	}
	if _, err := v.Authenticate("alice", "battery staple"); err != nil {
		t.Fatal(err)
	}
}
