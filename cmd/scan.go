package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/scan"
	"github.com/MayR-Labs/cloak-go/internal/utils"
)

var (
	scanHistory bool
	scanStrict  bool
)

var scanCmd = &cobra.Command{
	Use:   "scan [dir]",
	Short: "Find plaintext secrets in .env files (and optionally git history)",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		root := "."
		if len(args) == 1 {
			root = args[0]
		}
		findings, err := scan.Dir(root)
		if err != nil {
			return err
		}
		problems := len(findings)
		if len(findings) == 0 {
			success("No plaintext secrets found in .env files under %s", root)
		} else {
			warn("Plaintext secrets found:")
			for _, f := range findings {
				plain("  %s: %s (%s)", f.File, f.Key, f.Reason)
			}
			plain("Move them into the vault with `cloak import <file>`.")
		}
		if tracked := scan.GitTracked(root); len(tracked) > 0 {
			warn("Env files tracked by git (check they hold only cloak:// references): %s", strings.Join(tracked, ", "))
		}
		if scanHistory {
			if hist := scan.GitHistory(root); len(hist) > 0 {
				problems += len(hist)
				warn("Env files that appear in git history: %s", strings.Join(hist, ", "))
				plain("Secrets ever committed should be rotated at their source; removing them from history isn't enough.")
			} else {
				success("No env files in git history")
			}
		}
		if scanStrict && problems > 0 {
			return &exitError{code: 1}
		}
		return nil
	},
}

var hookCmd = &cobra.Command{
	Use:   "hook",
	Short: "Git pre-commit hook that blocks plaintext secrets in .env files",
}

var hookForce bool

const hookMarker = "# cloak pre-commit hook"

var hookInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install the pre-commit hook in this repository",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		out, err := exec.Command("git", "rev-parse", "--git-path", "hooks").Output()
		if err != nil {
			return errors.New("not inside a git repository")
		}
		dir := strings.TrimSpace(string(out))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		path := filepath.Join(dir, "pre-commit")
		line := "cloak hook pre-commit || exit 1"
		if existing, err := os.ReadFile(path); err == nil {
			if strings.Contains(string(existing), hookMarker) {
				success("Hook already installed at %s", path)
				return nil
			}
			if !hookForce {
				// Append to an existing hook rather than replacing it
				content := strings.TrimRight(string(existing), "\n") + "\n\n" + hookMarker + "\n" + line + "\n"
				if err := utils.WriteFileAtomic(path, []byte(content), 0o755); err != nil {
					return err
				}
				success("Added cloak to the existing hook at %s", path)
				return nil
			}
		}
		content := "#!/bin/sh\n" + hookMarker + "\n" + line + "\n"
		if err := utils.WriteFileAtomic(path, []byte(content), 0o755); err != nil {
			return err
		}
		success("Installed %s", path)
		return nil
	},
}

var hookPreCommitCmd = &cobra.Command{
	Use:   "pre-commit",
	Short: "Check staged .env files (run by the hook)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		findings, err := scan.Staged(".")
		if err != nil {
			return fmt.Errorf("cloak: could not read staged files: %w", err)
		}
		if len(findings) == 0 {
			return nil
		}
		printError(errors.New("cloak blocked this commit: staged .env files contain plaintext secrets"))
		for _, f := range findings {
			plain("  %s: %s (%s)", f.File, f.Key, f.Reason)
		}
		plain("Run `cloak import <file>` to move them into the vault, or commit with --no-verify if this is a false positive.")
		return &exitError{code: 1}
	},
}

func init() {
	rootCmd.AddCommand(scanCmd, hookCmd)
	hookCmd.AddCommand(hookInstallCmd, hookPreCommitCmd)
	scanCmd.Flags().BoolVar(&scanHistory, "history", false, "also look for env files ever committed to git")
	scanCmd.Flags().BoolVar(&scanStrict, "strict", false, "exit 1 when anything is found (for CI)")
	hookInstallCmd.Flags().BoolVar(&hookForce, "force", false, "replace an existing pre-commit hook instead of appending")
}
