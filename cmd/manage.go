package cmd

import (
	"errors"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/project"
	"github.com/MayR-Labs/cloak-go/internal/tui"
	"github.com/MayR-Labs/cloak-go/internal/utils"
	"github.com/MayR-Labs/cloak-go/internal/vault"
)

var manageCmd = &cobra.Command{
	Use:   "manage",
	Short: "Browse and edit projects, environments and values in a terminal UI",
	Long: `Opens a terminal UI. It starts in the current directory's project when
there is one. Values stay hidden until you reveal them (each reveal is
audited), and the UI closes itself after the unlock TTL without a keypress.

  🌐 Globals    your values shared by every project (also ` + "`cloak globals`" + `)
  @@            enter as a value to link it to a value in another project,
                environment or your globals; changing the original changes
                it everywhere
  global or custom
                adding a key that also exists as a global asks whether to use
                the global or enter a custom value

Keys added or linked here for the current directory's project are declared
in .cloak.yaml.`,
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
		var onSet func(p *vault.Project, key string)
		if ctx, err := currentProject(s); err == nil {
			start, env = ctx.p, ctx.env
			// Values added here for this directory's project get declared, so
			// `cloak run` injects them
			if cfg := ctx.cfg; cfg != nil && cfg.Secrets != nil {
				onSet = func(p *vault.Project, key string) {
					if p.ID != cfg.Project {
						return
					}
					if _, ok := cfg.Secrets.Get(key); ok {
						return
					}
					cfg.Set(project.Secret{Name: key})
					_ = cfg.Save(cfg.Dir)
					for _, f := range cfg.Files() {
						_, _ = updateManagedBlock(f, cfg.Secrets.Names())
					}
				}
			}
		}
		return tui.Run(s, start, env, unlockTTL(), onSet)
	},
}

func init() {
	rootCmd.AddCommand(manageCmd)
}
