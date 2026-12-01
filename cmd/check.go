package cmd

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/dotenv"
	"github.com/MayR-Labs/cloak-go/internal/project"
	"github.com/MayR-Labs/cloak-go/internal/utils"
	"github.com/MayR-Labs/cloak-go/internal/vault"
)

var checkFix bool

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Check that every declared secret is set in the current environment",
	Long: `Lists the secrets declared in .cloak.yaml and whether each has a value in the
current environment (without decrypting anything). Also reports vault values
nobody declared, leftover v0.1 references and out-of-date managed comments
in env files (--fix rewrites them).

Exits 1 when a required secret is missing, so it works in scripts.`,
	Args: cobra.NoArgs,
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
		cfg := ctx.cfg
		if cfg == nil {
			return fmt.Errorf("no %s for %s in this directory", project.FileName, ctx.p.Name)
		}
		if cfg.Secrets == nil {
			return errors.New("this project has no secrets section yet (v0.1); run `cloak migrate`")
		}
		r := newResolver(s, ctx, "check")
		info("📋 %s / %s: %d declared secret(s)", ctx.p.Name, ctx.env, len(cfg.Secrets))

		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		missing := 0
		for _, sec := range cfg.Secrets {
			ref, err := sec.Ref()
			status, mark := "", ""
			if err == nil {
				var ok bool
				ok, err = r.exists(ref)
				switch {
				case err != nil:
				case ok:
					mark, status = "✓", "set"
				case sec.Optional:
					mark, status = "–", "optional, not set"
				default:
					missing++
					mark, status = "✗", "missing"
					switch {
					case ref.Global:
						status += fmt.Sprintf(" (cloak globals set %s)", ref.Key)
					case sec.From == "":
						status += fmt.Sprintf(" (cloak set %s)", sec.Name)
					}
				}
			}
			if err != nil {
				missing++
				mark, status = "✗", err.Error()
			}
			from := ""
			if sec.From != "" {
				from = "← " + sec.From
			}
			fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n", mark, sec.Name, from, status)
		}
		if err := w.Flush(); err != nil {
			return err
		}

		keys, err := s.Keys(ctx.p, ctx.env)
		if err != nil {
			return err
		}
		var undeclared []string
		for _, k := range keys {
			if _, ok := cfg.Secrets.Get(k.Key); !ok {
				undeclared = append(undeclared, k.Key)
			}
		}
		if len(undeclared) > 0 {
			plain("")
			warn("In the vault but not declared (not injected): %s", strings.Join(undeclared, ", "))
			plain("   `cloak declare %s` to inject them, or `cloak unset` to delete them", strings.Join(undeclared, " "))
		}
		if files := legacyRefFiles(cfg); len(files) > 0 {
			warn("%s still contain v0.1 cloak:// references; run `cloak migrate`", strings.Join(files, ", "))
		}

		var stale []string
		for _, file := range cfg.Files() {
			f, err := readEnvFile(file)
			if err != nil || f == nil {
				continue
			}
			if strings.Join(f.ManagedKeys(), ",") != strings.Join(cfg.Secrets.Names(), ",") {
				stale = append(stale, relPath(cfg, file))
			}
		}
		if len(stale) > 0 {
			if checkFix {
				if err := syncManagedBlocks(cfg); err != nil {
					return err
				}
			} else {
				warn("The managed secrets comment is out of date in %s (`cloak check --fix`)", strings.Join(stale, ", "))
			}
		}

		if missing > 0 {
			plain("")
			printError(fmt.Errorf("%d required secret(s) missing in %s/%s", missing, ctx.p.Slug, ctx.env))
			return &exitError{code: 1}
		}
		plain("")
		success("All required secrets are set")
		return nil
	},
}

var migrateYes bool

var migrateCmd = &cobra.Command{
	Use:   "migrate",
	Short: "Upgrade a v0.1 project: move cloak:// references from .env into .cloak.yaml",
	Long: `For projects set up with cloak v0.1, whose .env files hold
KEY="cloak://KEY" references:

  1. each reference becomes a declaration in the secrets section of .cloak.yaml
     (other-environment references keep their source; references to other
     projects become linked values in the current environment)
  2. those lines are removed from the env files, and the managed secrets
     comment is added at the top
  3. values in the vault that no reference pointed at can be declared too,
     since v0.1 injected everything`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := requireConfig()
		if err != nil {
			return err
		}
		var found []project.Secret
		type pendingLink struct {
			name string
			ref  dotenv.LegacyRef
		}
		var links []pendingLink
		type edit struct {
			path string
			f    *dotenv.File
			keys []string
		}
		var edits []edit
		for _, file := range cfg.Files() {
			f, err := readEnvFile(file)
			if err != nil {
				return err
			}
			if f == nil {
				continue
			}
			var keys []string
			for _, e := range f.Entries() {
				if !dotenv.IsRef(e.Value) {
					continue
				}
				ref, err := dotenv.ParseLegacyRef(e.Value)
				if err != nil {
					return fmt.Errorf("%s: %s: %w", relPath(cfg, file), e.Key, err)
				}
				sec := project.Secret{Name: e.Key}
				switch {
				case ref.Project != "":
					// Other projects can't be referenced any more: link the value
					links = append(links, pendingLink{e.Key, ref})
				case ref.Env != "" || ref.Key != e.Key:
					sec.From = dotenv.Ref{Env: ref.Env, Key: ref.Key}.Source()
				}
				found = append(found, sec)
				keys = append(keys, e.Key)
			}
			if len(keys) > 0 {
				edits = append(edits, edit{file, f, keys})
			}
		}

		if cfg.Secrets == nil {
			cfg.Secrets = project.Secrets{}
		}
		for _, sec := range found {
			cfg.Set(sec)
		}

		// v0.1 injected every vault value: offer to declare the rest
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		for _, l := range links {
			src, err := s.Project(l.ref.Project)
			if err != nil {
				return fmt.Errorf("%s points at project %q: %w", l.name, l.ref.Project, err)
			}
			env := l.ref.Env
			if env == "" {
				env = ctx.env
			}
			if err := s.SetLink(ctx.p, ctx.env, l.name, vault.Link{ProjectID: src.ID, Env: env, Key: l.ref.Key}); err != nil {
				return fmt.Errorf("%s: %w", l.name, err)
			}
			success("Linked %s/%s to %s/%s/%s", ctx.env, l.name, src.Slug, env, l.ref.Key)
		}
		keys, err := s.Keys(ctx.p, ctx.env)
		if err != nil {
			return err
		}
		// Keys some declaration already reads (e.g. RENAMED: "B") aren't "extra"
		used := map[string]bool{}
		for _, sec := range cfg.Secrets {
			if ref, err := sec.Ref(); err == nil && !ref.Global && (ref.Env == "" || ref.Env == ctx.env) {
				used[ref.Key] = true
			}
		}
		var extra []string
		for _, k := range keys {
			if !used[k.Key] {
				extra = append(extra, k.Key)
			}
		}
		if len(extra) > 0 {
			ok := migrateYes || nonInteractive
			if !ok {
				answer, err := utils.ReadLine(utils.Colorize(utils.ColorYellow,
					fmt.Sprintf("Also declare %d vault value(s) no reference pointed at (%s)? v0.1 injected them. (Y/n): ",
						len(extra), strings.Join(extra, ", "))))
				if err != nil && !errors.Is(err, utils.ErrNoInput) {
					return err
				}
				ok = answer == "" || strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")
			}
			if ok {
				for _, k := range extra {
					cfg.Set(project.Secret{Name: k})
				}
			}
		}

		if err := cfg.Save(cfg.Dir); err != nil {
			return err
		}
		for _, e := range edits {
			e.f.Remove(e.keys)
			st, err := os.Stat(e.path)
			if err != nil {
				return err
			}
			if err := utils.WriteFileAtomic(e.path, []byte(e.f.String()), st.Mode().Perm()); err != nil {
				return err
			}
			success("Moved %d reference(s) out of %s", len(e.keys), relPath(cfg, e.path))
		}
		if err := syncManagedBlocks(cfg); err != nil {
			return err
		}
		success("%s now declares %d secret(s): %s", project.FileName, len(cfg.Secrets), strings.Join(cfg.Secrets.Names(), ", "))
		plain("Run `cloak check` to confirm every secret is set.")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(checkCmd, migrateCmd)
	checkCmd.Flags().BoolVar(&checkFix, "fix", false, "rewrite out-of-date managed comments in env files")
	migrateCmd.Flags().BoolVarP(&migrateYes, "yes", "y", false, "also declare vault values without asking")
}
