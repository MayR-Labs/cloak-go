package cmd

import (
	"errors"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/tui"
	"github.com/MayR-Labs/cloak-go/internal/utils"
	"github.com/MayR-Labs/cloak-go/internal/vault"
)

var manageCmd = &cobra.Command{
	Use:   "manage",
	Short: "Browse and edit projects, environments and values in a terminal UI",
	Long: `Opens a terminal UI. It starts in the current directory's project when
there is one. Values stay hidden until you reveal them (each reveal is
audited), and the UI closes itself after the unlock TTL without a keypress.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if !utils.StdinIsTerminal() {
			return errors.New("cloak manage needs an interactive terminal")
		}
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		var start *vault.Project
		env := ""
		if ctx, err := currentProject(s); err == nil {
			start, env = ctx.p, ctx.env
		}
		return tui.Run(s, start, env, unlockTTL())
	},
}

func init() {
	rootCmd.AddCommand(manageCmd)
}
