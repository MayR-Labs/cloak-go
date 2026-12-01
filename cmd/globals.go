package cmd

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/utils"
	"github.com/MayR-Labs/cloak-go/internal/vault"
)

var globalsReveal bool

var globalsCmd = &cobra.Command{
	Use:     "globals",
	Aliases: []string{"global"},
	Short:   "Manage your global values, shared by all your projects",
	Long: `Global values belong to you, not to a project: set GITHUB_TOKEN once and
use it everywhere. Projects use a global in one of two ways:

  .cloak.yaml        GITHUB_TOKEN: "@global/GITHUB_TOKEN"
  cloak manage       add GITHUB_TOKEN and choose "use global"

Globals are per user and have no environments. On a machine with several
cloak users, each has their own.`,
	Example: `  cloak globals                     # list
  cloak globals set GITHUB_TOKEN    # prompt without echo
  cloak globals get GITHUB_TOKEN
  cloak globals unset GITHUB_TOKEN`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error { return listGlobals() },
}

func withGlobals(fn func(s *vault.Session, g *vault.Project) error) error {
	s, done, err := openSession()
	if err != nil {
		return err
	}
	defer done()
	g, err := s.Globals()
	if err != nil {
		return err
	}
	return fn(s, g)
}

func listGlobals() error {
	return withGlobals(func(s *vault.Session, g *vault.Project) error {
		keys, err := s.Keys(g, vault.GlobalEnv)
		if err != nil {
			return err
		}
		info("🌐 Global values for %s (%d)", s.Username, len(keys))
		if len(keys) == 0 {
			plain("None yet. Add one with `cloak globals set KEY`.")
			return nil
		}
		var vals map[string]string
		if globalsReveal {
			if vals, err = s.Values(g, vault.GlobalEnv, nil, "globals --reveal"); err != nil {
				return err
			}
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		header := "KEY\tUPDATED"
		if globalsReveal {
			header += "\tVALUE"
		}
		fmt.Fprintln(w, header)
		for _, k := range keys {
			line := fmt.Sprintf("%s\t%s", k.Key, ago(k.UpdatedAt))
			if k.Link != nil {
				line += "\t→ " + k.Link.String()
			} else if globalsReveal {
				line += "\t" + strings.ReplaceAll(vals[k.Key], "\n", `\n`)
			}
			fmt.Fprintln(w, line)
		}
		return w.Flush()
	})
}

var globalsListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List your global values",
	Args:    cobra.NoArgs,
	RunE:    func(cmd *cobra.Command, args []string) error { return listGlobals() },
}

var globalsSetCmd = &cobra.Command{
	Use:   "set KEY [VALUE] | KEY=VALUE...",
	Short: "Set global values (prompts without echo when VALUE is omitted)",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		values := map[string]string{}
		switch {
		case strings.Contains(args[0], "="):
			for _, a := range args {
				k, v, ok := strings.Cut(a, "=")
				if !ok {
					return fmt.Errorf("mix of KEY=VALUE and KEY arguments: %q", a)
				}
				values[k] = v
			}
		case len(args) == 2:
			values[args[0]] = args[1]
		case len(args) == 1:
			if err := vault.ValidateKey(args[0]); err != nil {
				return err
			}
			v, err := readSecretValue(args[0])
			if err != nil {
				return err
			}
			values[args[0]] = v
		default:
			return errors.New("use `cloak globals set KEY [VALUE]` or `cloak globals set KEY=VALUE...`")
		}
		return withGlobals(func(s *vault.Session, g *vault.Project) error {
			if err := s.SetValues(g, vault.GlobalEnv, values, "set"); err != nil {
				return err
			}
			success("Saved global %s", strings.Join(sortedKeys(values), ", "))
			return nil
		})
	},
}

var globalsGetCmd = &cobra.Command{
	Use:   "get KEY",
	Short: "Print a global value",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withGlobals(func(s *vault.Session, g *vault.Project) error {
			v, err := s.GetValue(g, vault.GlobalEnv, args[0], "globals get")
			if err != nil {
				return err
			}
			fmt.Print(v)
			if utils.StdinIsTerminal() {
				fmt.Println()
			}
			return nil
		})
	},
}

var globalsUnsetCmd = &cobra.Command{
	Use:     "unset KEY...",
	Aliases: []string{"rm"},
	Short:   "Delete global values",
	Long: `Deletes global values. Projects that declare "@global/KEY" will then report
it missing, and values linked to it in cloak manage stop resolving.`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withGlobals(func(s *vault.Session, g *vault.Project) error {
			for _, k := range args {
				if err := s.Unset(g, vault.GlobalEnv, k); err != nil {
					return fmt.Errorf("%s is not a global value", k)
				}
				success("Removed global %s", k)
			}
			return nil
		})
	},
}

func init() {
	rootCmd.AddCommand(globalsCmd)
	globalsCmd.AddCommand(globalsListCmd, globalsSetCmd, globalsGetCmd, globalsUnsetCmd)
	globalsCmd.Flags().BoolVar(&globalsReveal, "reveal", false, "show values too")
	globalsListCmd.Flags().BoolVar(&globalsReveal, "reveal", false, "show values too")
}
