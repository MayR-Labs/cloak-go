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

func TestGlobalsAndLinks(t *testing.T) {
	v := newVault(t)
	alice, _ := v.CreateFirstAdmin("alice", "correct horse")
	g, err := alice.Globals()
	if err != nil || !g.Global {
		t.Fatalf("Globals: %+v %v", g, err)
	}
	if again, _ := alice.Globals(); again.ID != g.ID {
		t.Fatal("Globals must return the same store")
	}
	if err := alice.SetValue(g, GlobalEnv, "GITHUB_TOKEN", "ghp_1"); err != nil {
		t.Fatal(err)
	}
	if ps, _ := alice.Projects(); len(ps) != 0 {
		t.Fatalf("globals must not be listed as a project: %+v", ps)
	}

	api, _ := alice.CreateProject("", "api")
	web, _ := alice.CreateProject("", "web")
	if err := alice.SetValue(api, "dev", "DB_URL", "postgres://a"); err != nil {
		t.Fatal(err)
	}
	if err := alice.SetLink(web, "dev", "GITHUB_TOKEN", Link{ProjectID: g.ID, Env: GlobalEnv, Key: "GITHUB_TOKEN"}); err != nil {
		t.Fatal(err)
	}
	if err := alice.SetLink(web, "dev", "DATABASE_URL", Link{ProjectID: api.ID, Env: "dev", Key: "DB_URL"}); err != nil {
		t.Fatal(err)
	}
	vals, err := alice.Values(web, "dev", nil, "")
	if err != nil || vals["GITHUB_TOKEN"] != "ghp_1" || vals["DATABASE_URL"] != "postgres://a" {
		t.Fatalf("linked values = %v, %v", vals, err)
	}
	// Changing the source changes it everywhere
	_ = alice.SetValue(api, "dev", "DB_URL", "postgres://b")
	if got, _ := alice.GetValue(web, "dev", "DATABASE_URL", ""); got != "postgres://b" {
		t.Fatalf("after source change = %q", got)
	}
	keys, _ := alice.Keys(web, "dev")
	if len(keys) != 2 || keys[0].Link == nil || keys[0].Link.String() != "api/dev/DB_URL" || keys[1].Link.String() != "globals/GITHUB_TOKEN" {
		t.Fatalf("Keys = %+v", keys)
	}

	// Broken targets, self links and cycles are refused
	if err := alice.SetLink(web, "dev", "X", Link{ProjectID: api.ID, Env: "dev", Key: "NOPE"}); err == nil {
		t.Error("link to a missing key must fail")
	}
	if err := alice.SetLink(api, "dev", "LOOP", Link{ProjectID: api.ID, Env: "dev", Key: "LOOP"}); err == nil {
		t.Error("self link must fail")
	}
	_ = alice.SetLink(api, "dev", "A", Link{ProjectID: web.ID, Env: "dev", Key: "DATABASE_URL"})
	if err := alice.SetLink(web, "dev", "DATABASE_URL", Link{ProjectID: api.ID, Env: "dev", Key: "A"}); err == nil {
		t.Error("cycle must fail")
	}

	// Rotation re-encrypts links too
	if err := alice.RotateKey(web); err != nil {
		t.Fatal(err)
	}
	if got, err := alice.GetValue(web, "dev", "GITHUB_TOKEN", ""); err != nil || got != "ghp_1" {
		t.Fatalf("after rotation: %q %v", got, err)
	}
	// Flipping is_link is detected
	if _, err := v.st.DB.Exec(`UPDATE env_values SET is_link = 0 WHERE key = 'GITHUB_TOKEN'`); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.GetValue(web, "dev", "GITHUB_TOKEN", ""); err == nil {
		t.Error("flipped is_link must fail to decrypt")
	}
	_, _ = v.st.DB.Exec(`UPDATE env_values SET is_link = 1 WHERE key = 'GITHUB_TOKEN'`)

	// A deleted source breaks the link with a clear error
	_ = alice.DeleteProject(api)
	if _, err := alice.GetValue(web, "dev", "DATABASE_URL", ""); err == nil {
		t.Error("link to a deleted project must fail")
	}

	// Globals are per user; removing a user removes theirs
	if _, err := alice.AddUser("bob", "bob-password", false); err != nil {
		t.Fatal(err)
	}
	bob, _ := v.Authenticate("bob", "bob-password")
	bg, _ := bob.Globals()
	if bg.ID == g.ID {
		t.Fatal("bob must not share alice's globals")
	}
	if _, err := bob.ProjectByID(g.ID); err == nil {
		t.Fatal("bob can read alice's globals")
	}
	bp, _ := bob.CreateProject("", "bobs")
	if err := bob.Grant(bp, "alice", RoleOwner); err != nil {
		t.Fatal(err)
	}
	if err := alice.RemoveUser("bob"); err != nil {
		t.Fatalf("RemoveUser (created a project): %v", err)
	}
}
