package scan

import "testing"

func TestContent(t *testing.T) {
	src := `
DATABASE_URL=postgres://user:hunter22@db:5432/app
STRIPE_KEY=sk_live_abcdef123456
API_TOKEN=cloak://API_TOKEN
APP_NAME=my-app
PASSWORD=changeme
JWT_SECRET=0d9f8a7b6c5e4d3c2b1a
RANDOM=Zx9QpL2mW8rT4vB7nK1sD6fH3jG5
DEBUG=true
`
	got := map[string]bool{}
	for _, f := range Content(".env", src) {
		got[f.Key] = true
	}
	for _, k := range []string{"DATABASE_URL", "STRIPE_KEY", "JWT_SECRET", "RANDOM"} {
		if !got[k] {
			t.Errorf("%s should be flagged", k)
		}
	}
	for _, k := range []string{"API_TOKEN", "APP_NAME", "PASSWORD", "DEBUG"} {
		if got[k] {
			t.Errorf("%s should not be flagged", k)
		}
	}
}

func TestIsEnvFile(t *testing.T) {
	for name, want := range map[string]bool{
		".env": true, ".env.local": true, "prod.env": true, "apps/web/.env.production": true,
		".env.example": false, ".env.local.encrypted": false, ".env.local.meta": false, "env.go": false,
	} {
		if IsEnvFile(name) != want {
			t.Errorf("IsEnvFile(%q) = %v", name, !want)
		}
	}
}
