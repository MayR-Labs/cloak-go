package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/project"
	"github.com/MayR-Labs/cloak-go/internal/utils"
	"github.com/MayR-Labs/cloak-go/internal/vault"
)

var setCmd = &cobra.Command{
	Use:   "set KEY [VALUE] | KEY=VALUE...",
	Short: "Store a value (prompts without echo when VALUE is omitted)",
	Long: `Stores values in the current project and environment.

Prefer leaving VALUE out: you'll be prompted without echo, so the secret
doesn't land in your shell history. Piped input is read too.`,
	Example: `  cloak set STRIPE_KEY                  # prompt (hidden)
  cat key.pem | cloak set TLS_KEY       # from stdin
  cloak set -e staging API_URL=https://staging.example.com`,
	Args: cobra.MinimumNArgs(1),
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
			return errors.New("use `cloak set KEY [VALUE]` or `cloak set KEY=VALUE...`")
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
		if err := s.SetValues(ctx.p, ctx.env, values, "set"); err != nil {
			return err
		}
		success("Saved %s in %s/%s", strings.Join(sortedKeys(values), ", "), ctx.p.Slug, ctx.env)
		if ctx.cfg != nil && !noDeclare && ctx.cfg.Secrets != nil {
			var added []string
			for _, k := range sortedKeys(values) {
				if _, ok := ctx.cfg.Secrets.Get(k); !ok {
					ctx.cfg.Set(project.Secret{Name: k})
					added = append(added, k)
				}
			}
			if len(added) > 0 {
				if err := saveConfig(ctx.cfg); err != nil {
					return err
				}
				success("Declared %s in %s", strings.Join(added, ", "), project.FileName)
			}
		}
		return nil
	},
}

func readSecretValue(key string) (string, error) {
	if !utils.StdinIsTerminal() {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", err
		}
		return strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r"), nil
	}
	if nonInteractive {
		return "", errors.New("no value given (pass it on stdin)")
	}
	return utils.ReadPassword(utils.Colorize(utils.ColorBlue, fmt.Sprintf("🔑 Value for %s: ", key)))
}

var getCmd = &cobra.Command{
	Use:   "get KEY",
	Short: "Print one value to stdout (recorded in the audit log)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		v, err := s.GetValue(ctx.p, ctx.env, args[0], "get")
		if err != nil {
			return err
		}
		fmt.Print(v)
		if utils.StdinIsTerminal() {
			fmt.Println()
		}
		return nil
	},
}

var unsetCmd = &cobra.Command{
	Use:     "unset KEY...",
	Aliases: []string{"rm"},
	Short:   "Delete values (their history is kept)",
	Args:    cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		var undeclared []string
		for _, k := range args {
			if err := s.Unset(ctx.p, ctx.env, k); err != nil {
				return err
			}
			success("Removed %s from %s/%s", k, ctx.p.Slug, ctx.env)
			if ctx.cfg == nil || noDeclare {
				continue
			}
			if sec, ok := ctx.cfg.Secrets.Get(k); ok && sec.From == "" {
				inOther, err := keyInAnyEnv(s, ctx.p, k)
				if err != nil {
					return err
				}
				if inOther {
					plain("%s is still set in another environment, so it stays declared", k)
				} else {
					ctx.cfg.Remove(k)
					undeclared = append(undeclared, k)
				}
			}
		}
		if len(undeclared) > 0 {
			if err := saveConfig(ctx.cfg); err != nil {
				return err
			}
			success("Undeclared %s in %s", strings.Join(undeclared, ", "), project.FileName)
		}
		return nil
	},
}

var listReveal bool

var listCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List the keys in the current environment",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		keys, err := s.Keys(ctx.p, ctx.env)
		if err != nil {
			return err
		}
		var vals map[string]string
		if listReveal {
			if vals, err = s.Values(ctx.p, ctx.env, nil, "list --reveal"); err != nil {
				return err
			}
		}
		info("📦 %s / %s (%d keys, you are %s)", ctx.p.Name, ctx.env, len(keys), ctx.p.Role)
		if len(keys) == 0 {
			envs, _ := s.Environments(ctx.p)
			plain("No values yet. Add one with `cloak set KEY`.")
			if len(envs) > 0 {
				plain("Environments with values: %s", strings.Join(envs, ", "))
			}
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		header := "KEY\tUPDATED\tBY"
		if listReveal {
			header += "\tVALUE"
		}
		fmt.Fprintln(w, header)
		for _, k := range keys {
			line := fmt.Sprintf("%s\t%s\t%s", k.Key, ago(k.UpdatedAt), k.UpdatedBy)
			switch {
			case listReveal:
				line += "\t" + strings.ReplaceAll(vals[k.Key], "\n", `\n`)
				if k.Link != nil {
					line += "  (→ " + k.Link.String() + ")"
				}
			case k.Link != nil:
				line += "\t→ " + k.Link.String()
			}
			fmt.Fprintln(w, line)
		}
		return w.Flush()
	},
}

var historyReveal bool

var historyCmd = &cobra.Command{
	Use:   "history KEY",
	Short: "Show every change to a key",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		h, err := s.History(ctx.p, ctx.env, args[0])
		if err != nil {
			return err
		}
		if len(h) == 0 {
			return fmt.Errorf("%s has no history in %s/%s", args[0], ctx.p.Slug, ctx.env)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "WHEN\tWHO\tACTION\tVALUE")
		for _, e := range h {
			val := ""
			switch {
			case e.Link != nil:
				val = "→ " + e.Link.String()
			case e.Action == "set":
				val = maskValue(e.Value)
				if historyReveal {
					val = strings.ReplaceAll(e.Value, "\n", `\n`)
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", e.ChangedAt.Local().Format("2006-01-02 15:04"), e.ChangedBy, e.Action, val)
		}
		return w.Flush()
	},
}

// keyInAnyEnv reports whether key still has a value in any environment
func keyInAnyEnv(s *vault.Session, p *vault.Project, key string) (bool, error) {
	envs, err := s.Environments(p)
	if err != nil {
		return false, err
	}
	for _, env := range envs {
		keys, err := s.Keys(p, env)
		if err != nil {
			return false, err
		}
		for _, k := range keys {
			if k.Key == key {
				return true, nil
			}
		}
	}
	return false, nil
}

func maskValue(v string) string {
	return fmt.Sprintf("•••••• (%d chars)", len(v))
}

func init() {
	rootCmd.AddCommand(setCmd, getCmd, unsetCmd, listCmd, historyCmd)
	setCmd.Flags().BoolVar(&noDeclare, "no-declare", false, "don't add the keys to .cloak.yaml")
	unsetCmd.Flags().BoolVar(&noDeclare, "no-declare", false, "don't remove the keys from .cloak.yaml")
	listCmd.Flags().BoolVar(&listReveal, "reveal", false, "show values too")
	historyCmd.Flags().BoolVar(&historyReveal, "reveal", false, "show full values")
}
