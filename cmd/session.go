package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/MayR-Labs/cloak-go/internal/agent"
	"github.com/MayR-Labs/cloak-go/internal/paths"
	"github.com/MayR-Labs/cloak-go/internal/project"
	"github.com/MayR-Labs/cloak-go/internal/utils"
	"github.com/MayR-Labs/cloak-go/internal/vault"
)

// Environment variables for non-interactive use (CI, scripts). Exporting a
// password in your shell profile defeats the point of cloak; don't.
const (
	UsernameEnvVar       = "CLOAK_USERNAME"
	PasswordEnvVar       = "CLOAK_PASSWORD"
	ExportPasswordEnvVar = "CLOAK_EXPORT_PASSWORD"
	EnvEnvVar            = "CLOAK_ENV"
	TTLEnvVar            = "CLOAK_TTL"
)

const maxLoginAttempts = 3

// openVault opens the vault and checks setup has run
func openVault() (*vault.Vault, error) {
	v, err := vault.Open()
	if err != nil {
		return nil, err
	}
	has, err := v.HasUsers()
	if err != nil {
		v.Close()
		return nil, err
	}
	if !has {
		v.Close()
		return nil, errors.New("cloak isn't set up yet; run `cloak setup` to create your vault and admin user")
	}
	return v, nil
}

func agentClient() (*agent.Client, string, error) {
	home, err := paths.EnsureHome()
	if err != nil {
		return nil, "", err
	}
	return &agent.Client{Socket: paths.SocketPath(home)}, home, nil
}

func unlockTTL() time.Duration {
	if s := os.Getenv(TTLEnvVar); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			return d
		}
		warn("ignoring invalid %s=%q (use e.g. 15m)", TTLEnvVar, s)
	}
	return agent.DefaultTTL
}

// openSession opens the vault and returns an unlocked session. Callers must
// call the returned close function, which wipes keys and closes the vault.
func openSession() (*vault.Session, func(), error) {
	v, err := openVault()
	if err != nil {
		return nil, nil, err
	}
	s, err := unlock(v, unlockTTL())
	if err != nil {
		v.Close()
		return nil, nil, err
	}
	return s, func() { s.Close(); v.Close() }, nil
}

// unlock reuses this terminal's cached unlock, or asks for a username and
// password and caches the result for ttl
func unlock(v *vault.Vault, ttl time.Duration) (*vault.Session, error) {
	client, home, err := agentClient()
	if err != nil {
		return nil, err
	}
	if !noCache && agent.Supported() {
		if u, err := client.Get(); err == nil {
			s, err := v.Resume(u.UserID, u.PrivateKey)
			if err == nil {
				return s, nil
			}
			_ = client.Lock(false) // cached key no longer matches the vault
		}
	}

	s, fromEnv, err := login(v)
	if err != nil {
		return nil, err
	}
	if fromEnv || noCache || !agent.Supported() {
		return s, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return s, nil
	}
	if err := client.Ensure(exe, []string{"agent", "serve"}, paths.AgentLogPath(home)); err != nil {
		warn("could not start the unlock agent (%v); you'll be asked again next time", err)
		return s, nil
	}
	key := s.PrivateKey()
	expires, err := client.Put(s.ID, s.Username, key, ttl)
	for i := range key {
		key[i] = 0
	}
	if err != nil {
		// e.g. no controlling terminal: nothing to bind the unlock to
		return s, nil
	}
	info("🔓 Unlocked as %s for %s in this terminal (`cloak lock` to forget)", s.Username, until(expires))
	return s, nil
}

// login authenticates from CLOAK_USERNAME/CLOAK_PASSWORD or interactive prompts
func login(v *vault.Vault) (*vault.Session, bool, error) {
	envUser, envPass := os.Getenv(UsernameEnvVar), os.Getenv(PasswordEnvVar)
	if envUser != "" && envPass != "" {
		s, err := v.Authenticate(envUser, envPass)
		return s, true, err
	}
	if nonInteractive {
		return nil, false, fmt.Errorf("vault is locked and --non-interactive is set (set %s and %s)", UsernameEnvVar, PasswordEnvVar)
	}
	if !utils.StdinIsTerminal() {
		return nil, false, fmt.Errorf("vault is locked and there is no terminal to ask for a password; run `cloak unlock` in your terminal first")
	}

	def := envUser
	if def == "" {
		def = defaultUsername(v)
	}
	info("🔐 Cloak vault is locked")
	for attempt := 1; ; attempt++ {
		username, err := promptUsername(def)
		if err != nil {
			return nil, false, err
		}
		pw, err := utils.ReadPassword(utils.Colorize(utils.ColorBlue, "🔑 Password: "))
		if err != nil {
			return nil, false, err
		}
		s, err := v.Authenticate(username, pw)
		if err == nil {
			return s, false, nil
		}
		if !errors.Is(err, vault.ErrBadCredentials) || attempt >= maxLoginAttempts {
			return nil, false, err
		}
		printError(err)
		def = username
	}
}

func promptUsername(def string) (string, error) {
	prompt := "👤 Username: "
	if def != "" {
		prompt = fmt.Sprintf("👤 Username [%s]: ", def)
	}
	name, err := utils.ReadLine(utils.Colorize(utils.ColorBlue, prompt))
	if err != nil {
		return "", err
	}
	if name == "" {
		name = def
	}
	if name == "" {
		return "", errors.New("username cannot be empty")
	}
	return name, nil
}

// defaultUsername suggests the only user, or the OS username if it exists
func defaultUsername(v *vault.Vault) string {
	names, err := v.Usernames()
	if err != nil || len(names) == 0 {
		return ""
	}
	if len(names) == 1 {
		return names[0]
	}
	if u, err := user.Current(); err == nil {
		for _, n := range names {
			if strings.EqualFold(n, u.Username) {
				return n
			}
		}
	}
	return ""
}

// newPassword prompts for a password twice
func newPassword(prompt string) (string, error) {
	if nonInteractive {
		return "", errors.New("a new password can't be set in --non-interactive mode")
	}
	pw, err := utils.ReadPassword(utils.Colorize(utils.ColorBlue, prompt))
	if err != nil {
		return "", err
	}
	if err := vault.ValidatePassword(pw); err != nil {
		return "", err
	}
	again, err := utils.ReadPassword(utils.Colorize(utils.ColorBlue, "🔑 Confirm password: "))
	if err != nil {
		return "", err
	}
	if again != pw {
		return "", errors.New("passwords do not match")
	}
	return pw, nil
}

// projectContext is the project and environment a command works on
type projectContext struct {
	cfg *project.Config // nil when --project is used outside a cloak directory
	p   *vault.Project
	env string
}

// currentProject resolves --project or the nearest .cloak.yaml
func currentProject(s *vault.Session) (*projectContext, error) {
	cfg, err := project.Find(".")
	if err != nil && !errors.Is(err, project.ErrNotFound) {
		return nil, err
	}
	ref := projectFlag
	if ref == "" {
		if cfg == nil {
			return nil, err
		}
		ref = cfg.Project
		exists, err := s.Vault().ProjectExists(cfg.Project)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, fmt.Errorf("project %q (%s) from %s isn't in your vault yet; run `cloak init` to create it",
				cfg.Name, cfg.Project, project.FileName)
		}
	}
	p, err := s.Project(ref)
	if err != nil {
		return nil, err
	}
	if cfg != nil && cfg.Project != p.ID {
		cfg = nil // --project points elsewhere; don't use this directory's env files
	}
	env, err := resolveEnv(cfg)
	if err != nil {
		return nil, err
	}
	return &projectContext{cfg: cfg, p: p, env: env}, nil
}

func resolveEnv(cfg *project.Config) (string, error) {
	env := envFlag
	if env == "" {
		env = os.Getenv(EnvEnvVar)
	}
	if env == "" && cfg != nil {
		env = cfg.Env()
	}
	if env == "" {
		env = project.DefaultEnv
	}
	return env, vault.ValidateEnv(env)
}
