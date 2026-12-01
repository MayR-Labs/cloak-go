package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/paths"
	"github.com/MayR-Labs/cloak-go/internal/project"
	"github.com/MayR-Labs/cloak-go/internal/utils"
	"github.com/MayR-Labs/cloak-go/internal/vault"
)

var setupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Create your local vault and its admin user (run once per machine)",
	Long: `Creates the encrypted vault in your cloak data directory and its first
user, who is an admin. Your password protects your private key: there is no
recovery if you forget it, so use a password manager.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		v, err := vault.Open()
		if err != nil {
			return err
		}
		defer v.Close()
		if has, err := v.HasUsers(); err != nil {
			return err
		} else if has {
			return errors.New("cloak is already set up on this machine; use `cloak user add` to add users")
		}
		def := ""
		if u, err := user.Current(); err == nil {
			def = u.Username
		}
		info("🧥 Setting up cloak")
		username, err := promptUsername(def)
		if err != nil {
			return err
		}
		pw, err := newPassword(fmt.Sprintf("🔑 Choose a password (min %d characters): ", vault.MinPasswordLength))
		if err != nil {
			return err
		}
		s, err := v.CreateFirstAdmin(username, pw)
		if err != nil {
			return err
		}
		defer s.Close()
		home, _ := paths.Home()
		success("Vault created at %s", paths.DBPath(home))
		success("Admin user %q created", s.Username)
		plain("\nNext, in a project directory:\n  cloak init            # link the directory to a new project\n  cloak import .env     # move existing secrets into the vault\n  cloak run -- npm run dev")
		return nil
	},
}

var (
	initName     string
	initEnvFiles []string
	initDefault  string
)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Link this directory to a vault project (creates .cloak.yaml)",
	Long: `Creates .cloak.yaml with a new project id (a ULID, so two projects with
the same name never collide) and creates the project in your vault.

If .cloak.yaml already exists (e.g. you cloned a teammate's repo), the project
is created in your local vault with the same id so you can add your values.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()

		wd, err := os.Getwd()
		if err != nil {
			return err
		}
		path := filepath.Join(wd, project.FileName)
		if utils.FileExists(path) {
			cfg, err := project.Load(path)
			if err != nil {
				return err
			}
			exists, err := s.Vault().ProjectExists(cfg.Project)
			if err != nil {
				return err
			}
			if exists {
				p, err := s.Project(cfg.Project)
				if err != nil {
					return err
				}
				success("Already linked to %s (%s); you are its %s", p.Name, p.Slug, p.Role)
				return nil
			}
			p, err := s.CreateProject(cfg.Project, cfg.Name)
			if err != nil {
				return err
			}
			success("Created project %s (%s) in your vault from %s", p.Name, p.Slug, project.FileName)
			plain("Add values with `cloak set KEY` or `cloak import-secure <file>` from a teammate's export.")
			return nil
		}

		name := initName
		if name == "" {
			name = filepath.Base(wd)
			if !nonInteractive {
				in, err := utils.ReadLine(utils.Colorize(utils.ColorBlue, fmt.Sprintf("📦 Project name [%s]: ", name)))
				if err != nil {
					return err
				}
				if in != "" {
					name = in
				}
			}
		}
		env := initDefault
		if env == "" {
			env = project.DefaultEnv
		}
		if err := vault.ValidateEnv(env); err != nil {
			return err
		}
		p, err := s.CreateProject("", name)
		if err != nil {
			return err
		}
		cfg := &project.Config{Project: p.ID, Name: p.Name, DefaultEnv: env, EnvFiles: initEnvFiles, Secrets: project.Secrets{}}
		if err := cfg.Save(wd); err != nil {
			return err
		}
		success("Created project %s (slug %s, id %s)", p.Name, p.Slug, p.ID)
		success("Wrote %s (commit it; it contains no secrets)", project.FileName)
		suggestImport(wd)
		return nil
	},
}

var linkCmd = &cobra.Command{
	Use:   "link <project>",
	Short: "Link this directory to an existing vault project",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		p, err := s.Project(args[0])
		if err != nil {
			return err
		}
		wd, err := os.Getwd()
		if err != nil {
			return err
		}
		if utils.FileExists(filepath.Join(wd, project.FileName)) {
			if ok, err := confirm(project.FileName+" already exists. Replace it?", false); err != nil || !ok {
				return err
			}
		}
		env := initDefault
		if env == "" {
			env = project.DefaultEnv
		}
		cfg := &project.Config{Project: p.ID, Name: p.Name, DefaultEnv: env, EnvFiles: initEnvFiles, Secrets: project.Secrets{}}
		if err := cfg.Save(wd); err != nil {
			return err
		}
		success("Linked this directory to %s (%s)", p.Name, p.Slug)
		return nil
	},
}

// suggestImport points at existing plaintext env files after init
func suggestImport(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var found []string
	for _, e := range entries {
		n := e.Name()
		if !e.IsDir() && (n == ".env" || strings.HasPrefix(n, ".env.")) && !strings.HasSuffix(n, ".example") &&
			!strings.HasSuffix(n, ".encrypted") && !strings.HasSuffix(n, ".meta") {
			found = append(found, n)
		}
	}
	if len(found) > 0 {
		plain("\nFound %s. Move the secrets into the vault with:", strings.Join(found, ", "))
		for _, f := range found {
			plain("  cloak import %s", f)
		}
	}
}

func init() {
	rootCmd.AddCommand(setupCmd, initCmd, linkCmd)
	initCmd.Flags().StringVar(&initName, "name", "", "project name (default: directory name)")
	for _, c := range []*cobra.Command{initCmd, linkCmd} {
		c.Flags().StringSliceVar(&initEnvFiles, "env-file", nil, "env files that get the managed secrets comment (default .env)")
		c.Flags().StringVar(&initDefault, "default-env", "", "default environment (default dev)")
	}
}
