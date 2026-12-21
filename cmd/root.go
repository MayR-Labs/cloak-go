// Package cmd defines cloak's CLI commands (Cobra). Commands stay thin:
// the logic lives in internal/.
package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	// Version is set at build time with -ldflags "-X .../cmd.Version=vX.Y.Z";
	// see useModuleVersion for `go install` builds.
	Version = "dev"

	// Global flags
	nonInteractive bool
	envFlag        string
	projectFlag    string
	noCache        bool
)

var rootCmd = &cobra.Command{
	Use:   "cloak",
	Short: "Cloak - keep secrets out of .env files",
	Long: `Cloak keeps your project's secrets in an encrypted local vault instead of
plaintext .env files that packages, AI agents and snooping eyes can read.

.cloak.yaml declares which secrets a project needs (safe to commit):

  secrets:
    DATABASE_URL:
    GITHUB_TOKEN: "@global/GITHUB_TOKEN"

your .env keeps only non-secret settings, and cloak injects the real values
at runtime:

  cloak run -- npm run dev

Commands that read secrets ask for your username and password. The unlock is
cached for 15 minutes in the terminal you typed it in, and only there.`,
	Version:       Version,
	SilenceUsage:  true,
	SilenceErrors: true, // Execute prints the error itself
}

// exitError carries a child process's exit code through Cobra
type exitError struct{ code int }

func (e *exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// Execute runs the root command
func Execute() {
	useModuleVersion()
	rootCmd.Version = Version
	if err := rootCmd.Execute(); err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			os.Exit(ee.code)
		}
		printError(err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&envFlag, "env", "e", "", "environment (default: $CLOAK_ENV, then default_env in .cloak.yaml, then dev)")
	rootCmd.PersistentFlags().StringVarP(&projectFlag, "project", "p", "", "project slug or id (default: the one in .cloak.yaml)")
	rootCmd.PersistentFlags().BoolVar(&nonInteractive, "non-interactive", false, "never prompt (use CLOAK_USERNAME and CLOAK_PASSWORD)")
	rootCmd.PersistentFlags().BoolVar(&noCache, "no-cache", false, "don't use or update the cached unlock; always ask for the password")
	rootCmd.SetVersionTemplate("cloak {{.Version}}\n")
}
