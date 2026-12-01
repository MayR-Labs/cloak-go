package cmd

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/dotenv"
	"github.com/MayR-Labs/cloak-go/internal/utils"
)

var (
	exportOnly  []string
	exportForce bool
	exportAll   bool
)

var exportCmd = &cobra.Command{
	Use:   "export <file>",
	Short: "Write the environment's values to a plaintext .env file",
	Long: `Writes the declared secrets for the current environment to a .env file
(0600 permissions). --all writes every value in the environment instead.

This puts secrets back on disk in plaintext, which is what cloak exists to
avoid. Prefer ` + "`cloak run`" + `; use this for tools that insist on a file, and
delete it when you're done. Use ` + "`cloak export-secure`" + ` to share values.`,
	Example: `  cloak export .env.local
  cloak export -e test --only DATABASE_URL .env.test.local`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		file := args[0]
		if err := checkOverwrite(file, exportForce); err != nil {
			return err
		}
		env, label, err := collectEnv("export "+file, exportOnly, exportAll)
		if err != nil {
			return err
		}
		header := fmt.Sprintf("Exported by cloak from %s on %s.\nPLAINTEXT SECRETS: do not commit; delete when done.",
			label, time.Now().Format("2006-01-02 15:04"))
		if err := utils.WriteFileAtomic(file, []byte(dotenv.Render(header, env)), 0o600); err != nil {
			return err
		}
		success("Wrote %d value(s) to %s", len(env), file)
		warnIfNotIgnored(file)
		return nil
	},
}

// checkOverwrite refuses to replace a file unless forced or confirmed
func checkOverwrite(file string, force bool) error {
	if force || !utils.FileExists(file) {
		return nil
	}
	ok, err := confirm(file+" already exists. Overwrite?", false)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s exists (use --force to overwrite)", file)
	}
	return nil
}

// warnIfNotIgnored warns when a plaintext file would be picked up by git
func warnIfNotIgnored(file string) {
	dir := filepath.Dir(file)
	if err := exec.Command("git", "-C", dir, "rev-parse", "--is-inside-work-tree").Run(); err != nil {
		return
	}
	if exec.Command("git", "-C", dir, "check-ignore", "-q", filepath.Base(file)).Run() != nil {
		warn("%s is not git-ignored. Add it to .gitignore so it isn't committed.", file)
	}
}

// encryptedPaths maps ".env.local" (or ".env.local.encrypted") to its
// plaintext, encrypted and metadata paths
func encryptedPaths(arg string) (plainPath, encPath, metaPath string) {
	plainPath = strings.TrimSuffix(strings.TrimSuffix(arg, ".meta"), ".encrypted")
	return plainPath, plainPath + ".encrypted", plainPath + ".meta"
}

func init() {
	rootCmd.AddCommand(exportCmd)
	exportCmd.Flags().StringSliceVar(&exportOnly, "only", nil, "export only these keys")
	exportCmd.Flags().BoolVarP(&exportForce, "force", "f", false, "overwrite an existing file")
	exportCmd.Flags().BoolVar(&exportAll, "all", false, "every value in the environment, not just declared secrets")
}
