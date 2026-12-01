package project

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `# my notes about this project
project: 01JDX4K8Z3QWB0V6Y7N2M5P9RT
name: my-app
default_env: dev
secrets:
  STRIPE_KEY:          # billing
  DATABASE_URL:
  GITHUB_TOKEN: "@global/GITHUB_TOKEN"
  STAGING_API: "@env:staging/API_URL"
  SENTRY_DSN: { optional: true }
  ANALYTICS_KEY:
    from: "@global/ANALYTICS_KEY"
    optional: true
custom_tool_setting: keep-me
`

func write(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestParseSecrets(t *testing.T) {
	c, err := Load(filepath.Join(write(t, sample), FileName))
	if err != nil {
		t.Fatal(err)
	}
	want := Secrets{
		{Name: "ANALYTICS_KEY", From: "@global/ANALYTICS_KEY", Optional: true},
		{Name: "DATABASE_URL"},
		{Name: "GITHUB_TOKEN", From: "@global/GITHUB_TOKEN"},
		{Name: "SENTRY_DSN", Optional: true},
		{Name: "STAGING_API", From: "@env:staging/API_URL"},
		{Name: "STRIPE_KEY"},
	}
	if len(c.Secrets) != len(want) {
		t.Fatalf("secrets = %+v", c.Secrets)
	}
	for i := range want {
		if c.Secrets[i] != want[i] {
			t.Errorf("secret %d = %+v, want %+v", i, c.Secrets[i], want[i])
		}
	}
	r, _ := c.Secrets[4].Ref()
	if r.Env != "staging" || r.Key != "API_URL" {
		t.Errorf("Ref = %+v", r)
	}
}

func TestSaveKeepsCommentsAndSorts(t *testing.T) {
	dir := write(t, sample)
	c, _ := Load(filepath.Join(dir, FileName))
	c.Set(Secret{Name: "A_NEW_KEY"})
	c.Remove("GITHUB_TOKEN")
	if err := c.Save(dir); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, FileName))
	out := string(data)
	for _, want := range []string{"# my notes about this project", "# billing", "custom_tool_setting: keep-me", "A_NEW_KEY:", "SENTRY_DSN: {optional: true}"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "GITHUB_TOKEN") {
		t.Errorf("removed key still present:\n%s", out)
	}
	if strings.Index(out, "A_NEW_KEY") > strings.Index(out, "DATABASE_URL") {
		t.Errorf("not sorted:\n%s", out)
	}
	again, err := Load(filepath.Join(dir, FileName))
	if err != nil || len(again.Secrets) != 6 {
		t.Fatalf("reload: %+v %v", again, err)
	}
}

func TestMissingVsEmptySecrets(t *testing.T) {
	old, _ := Load(filepath.Join(write(t, "project: 01JDX4K8Z3QWB0V6Y7N2M5P9RT\nname: old\n"), FileName))
	if old.Secrets != nil {
		t.Error("v0.1 file must have nil secrets")
	}
	dir := t.TempDir()
	c := &Config{Project: "01JDX4K8Z3QWB0V6Y7N2M5P9RT", Name: "new", Secrets: Secrets{}}
	if err := c.Save(dir); err != nil {
		t.Fatal(err)
	}
	fresh, _ := Load(filepath.Join(dir, FileName))
	if fresh.Secrets == nil || len(fresh.Secrets) != 0 {
		t.Errorf("empty section must round trip as empty, got %#v", fresh.Secrets)
	}
}

func TestInvalidSecrets(t *testing.T) {
	for _, bad := range []string{
		"secrets:\n  1BAD:\n",
		"secrets:\n  K: \"@env:BAD/K\"\n",
		"secrets:\n  K: { form: \"x\" }\n",
		"secrets:\n  K: \"@other-project/K\"\n",
		"secrets:\n  - K\n",
	} {
		if _, err := Load(filepath.Join(write(t, "project: 01JDX4K8Z3QWB0V6Y7N2M5P9RT\nname: x\n"+bad), FileName)); err == nil {
			t.Errorf("should fail:\n%s", bad)
		}
	}
}
