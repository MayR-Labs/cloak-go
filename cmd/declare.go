package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/dotenv"
	"github.com/MayR-Labs/cloak-go/internal/project"
	"github.com/MayR-Labs/cloak-go/internal/utils"
)

// noDeclare stops set/unset/import from editing .cloak.yaml
var noDeclare bool

func relPath(cfg *project.Config, path string) string {
	if rel, err := filepath.Rel(cfg.Dir, path); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return path
}

// saveConfig writes .cloak.yaml and refreshes the managed comment block in
// the project's env files (and any extra files, e.g. the one just imported)
func saveConfig(cfg *project.Config, extra ...string) error {
	if err := cfg.Save(cfg.Dir); err != nil {
		return err
	}
	return syncManagedBlocks(cfg, extra...)
}

// syncManagedBlocks rewrites the "# Cloak Managed Secrets" block at the top
// of each existing env file so it lists the declared secrets
func syncManagedBlocks(cfg *project.Config, extra ...string) error {
	seen := map[string]bool{}
	files := append(cfg.Files(), extra...)
	for _, file := range files {
		abs, err := filepath.Abs(file)
		if err != nil || seen[abs] {
			continue
		}
		seen[abs] = true
		changed, err := updateManagedBlock(abs, cfg.Secrets.Names())
		if err != nil {
			warn("could not update the managed block in %s: %v", relPath(cfg, abs), err)
			continue
		}
		if changed {
			info("📝 Updated the managed secrets list in %s", relPath(cfg, abs))
		}
	}
	return nil
}

func updateManagedBlock(path string, names []string) (bool, error) {
	f, err := readEnvFile(path)
	if err != nil || f == nil {
		return false, err
	}
	if !f.SetManagedBlock(names) {
		return false, nil
	}
	st, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return true, utils.WriteFileAtomic(path, []byte(f.String()), st.Mode().Perm())
}

// requireConfig returns the directory's .cloak.yaml for commands that edit it
func requireConfig() (*project.Config, error) {
	cfg, err := findConfig()
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

var (
	declareFrom     string
	declareOptional bool
)

var declareCmd = &cobra.Command{
	Use:   "declare KEY...",
	Short: "Declare secrets this project needs in .cloak.yaml (no password needed)",
	Long: `Adds keys to the secrets section of .cloak.yaml, which is what ` + "`cloak run`" + `
injects. Use --from to take the value from a global or another environment:

  @global/GITHUB_TOKEN    one of your global values (` + "`cloak globals`" + `)
  @env:staging/API_URL    this project's staging environment

To reuse a value from another project, link it in ` + "`cloak manage`" + ` by entering
@@ as the value.`,
	Example: `  cloak declare DATABASE_URL STRIPE_KEY
  cloak declare GITHUB_TOKEN --from @global/GITHUB_TOKEN
  cloak declare SENTRY_DSN --optional`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if declareFrom != "" && len(args) > 1 {
			return errors.New("--from applies to a single key")
		}
		if declareFrom != "" {
			if _, err := dotenv.ParseSource(declareFrom); err != nil {
				return err
			}
		}
		cfg, err := requireConfig()
		if err != nil {
			return err
		}
		if cfg.Secrets == nil && len(legacyRefFiles(cfg)) > 0 {
			return errors.New("this project still uses v0.1 cloak:// references; run `cloak migrate` first")
		}
		for _, k := range args {
			if err := dotenv.ValidateKey(k); err != nil {
				return err
			}
			cfg.Set(project.Secret{Name: k, From: declareFrom, Optional: declareOptional})
		}
		if err := saveConfig(cfg); err != nil {
			return err
		}
		success("Declared %s in %s", strings.Join(args, ", "), project.FileName)
		return nil
	},
}

var undeclareCmd = &cobra.Command{
	Use:   "undeclare KEY...",
	Short: "Stop injecting keys (removes them from .cloak.yaml; vault values are kept)",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := requireConfig()
		if err != nil {
			return err
		}
		var removed []string
		for _, k := range args {
			if cfg.Remove(k) {
				removed = append(removed, k)
			} else {
				warn("%s was not declared", k)
			}
		}
		if len(removed) == 0 {
			return nil
		}
		if err := saveConfig(cfg); err != nil {
			return err
		}
		success("Undeclared %s (values stay in the vault; `cloak unset` deletes them)", strings.Join(removed, ", "))
		return nil
	},
}

func init() {
	rootCmd.AddCommand(declareCmd, undeclareCmd)
	declareCmd.Flags().StringVar(&declareFrom, "from", "", "take the value from @global/KEY or @env:name/KEY")
	declareCmd.Flags().BoolVar(&declareOptional, "optional", false, "don't fail when the value isn't set")
}
