package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/dotenv"
	"github.com/MayR-Labs/cloak-go/internal/utils"
	"github.com/MayR-Labs/cloak-go/internal/vault"
)

var (
	importKeep   bool
	importDelete bool
)

var importCmd = &cobra.Command{
	Use:   "import <file>",
	Short: "Move a plaintext .env file's secrets into the vault",
	Long: `Stores every plain value from the file in the current project and
environment, then rewrites the file so each value becomes a reference:

  STRIPE_KEY=sk_live_123   ->   STRIPE_KEY="cloak://STRIPE_KEY"

Comments and layout are kept, and values that are already references are
skipped. Use --keep to leave the file alone or --delete to remove it.`,
	Example: `  cloak import .env
  cloak import -e staging .env.staging --delete`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if importKeep && importDelete {
			return fmt.Errorf("--keep and --delete can't be used together")
		}
		file := args[0]
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		f, err := dotenv.Parse(string(data))
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		values := map[string]string{}
		for _, e := range f.Entries() {
			if !dotenv.IsRef(e.Value) {
				values[e.Key] = e.Value
			}
		}
		if len(values) == 0 {
			info("Nothing to import: every value in %s is already a cloak:// reference", file)
			return nil
		}

		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		if err := importValues(s, ctx.p, ctx.env, values, "import"); err != nil {
			return err
		}

		switch {
		case importKeep:
			warn("%s still holds plaintext values (--keep)", file)
		case importDelete:
			if err := os.Remove(file); err != nil {
				return err
			}
			success("Deleted %s", file)
		default:
			for k := range values {
				f.SetValue(k, dotenv.Ref{Key: k}.String())
			}
			fi, err := os.Stat(file)
			if err != nil {
				return err
			}
			if err := utils.WriteFileAtomic(file, []byte(f.String()), fi.Mode().Perm()); err != nil {
				return err
			}
			success("Rewrote %s with cloak:// references (safe to commit now)", file)
		}
		plain("Old copies may remain in backups, editor history or git history; `cloak scan --history` checks git.")
		return nil
	},
}

// importValues stores values, asking before overwriting existing different ones
func importValues(s *vault.Session, p *vault.Project, env string, values map[string]string, action string) error {
	existing, err := s.Keys(p, env)
	if err != nil {
		return err
	}
	var clash []string
	for _, k := range existing {
		if _, ok := values[k.Key]; ok {
			clash = append(clash, k.Key)
		}
	}
	if len(clash) > 0 {
		current, err := s.Values(p, env, clash, action+" (compare)")
		if err != nil {
			return err
		}
		var changed []string
		for _, k := range clash {
			if current[k] != values[k] {
				changed = append(changed, k)
			}
		}
		if len(changed) > 0 {
			ok, err := confirm(fmt.Sprintf("Overwrite %d existing value(s) in %s/%s (%s)?", len(changed), p.Slug, env, strings.Join(changed, ", ")), false)
			if err != nil {
				return err
			}
			if !ok {
				for _, k := range changed {
					delete(values, k)
				}
				warn("Kept the existing values for %s", strings.Join(changed, ", "))
			}
		}
	}
	if len(values) == 0 {
		return nil
	}
	if err := s.SetValues(p, env, values, action); err != nil {
		return err
	}
	success("Imported %d value(s) into %s/%s", len(values), p.Slug, env)
	return nil
}

func init() {
	rootCmd.AddCommand(importCmd)
	importCmd.Flags().BoolVar(&importKeep, "keep", false, "leave the file unchanged")
	importCmd.Flags().BoolVar(&importDelete, "delete", false, "delete the file after importing")
}
