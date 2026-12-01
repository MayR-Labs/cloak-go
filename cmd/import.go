package cmd

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/dotenv"
	"github.com/MayR-Labs/cloak-go/internal/project"
	"github.com/MayR-Labs/cloak-go/internal/scan"
	"github.com/MayR-Labs/cloak-go/internal/utils"
	"github.com/MayR-Labs/cloak-go/internal/vault"
)

var (
	importKeep   bool
	importDelete bool
	importAll    bool
	importDetect bool
	importKeys   []string
)

var importCmd = &cobra.Command{
	Use:   "import <file>",
	Short: "Move secrets from a plaintext .env file into the vault",
	Long: `Stores the chosen values in the current project and environment, removes
those lines from the file and declares the keys in .cloak.yaml. Other lines
and comments stay as they are, and a managed comment at the top of the file
lists the keys cloak now handles:

  # Cloak Managed Secrets
  # The below keys are managed by cloak: see .cloak.yaml
  # DATABASE_URL
  # STRIPE_KEY

Without --all, --detect or --keys you're asked whether to import everything
or pick keys. In --non-interactive mode, or with piped input, everything is
imported.`,
	Example: `  cloak import .env
  cloak import .env --keys DATABASE_URL,STRIPE_KEY
  cloak import .env --detect          # only values that look like secrets
  cloak import -e staging .env.staging --delete`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if importKeep && importDelete {
			return errors.New("--keep and --delete can't be used together")
		}
		file := args[0]
		f, err := readEnvFile(file)
		if err != nil {
			return err
		}
		if f == nil {
			return fmt.Errorf("%s not found", file)
		}
		var candidates []dotenv.Line
		for _, e := range f.Entries() {
			if !dotenv.IsRef(e.Value) {
				candidates = append(candidates, e)
			}
		}
		if len(candidates) == 0 {
			info("Nothing to import from %s", file)
			return nil
		}
		keys, err := chooseImportKeys(file, candidates)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			info("Nothing selected")
			return nil
		}
		values := map[string]string{}
		for _, e := range candidates {
			for _, k := range keys {
				if e.Key == k {
					values[k] = e.Value // later duplicates win, like dotenv loaders
				}
			}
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
		imported, err := importValues(s, ctx.p, ctx.env, values, "import")
		if err != nil {
			return err
		}
		if len(imported) == 0 {
			return nil
		}

		// Declare first, so a failure never leaves values removed from .env
		// without a declaration
		extra := []string{}
		if ctx.cfg != nil && !noDeclare {
			declareKeys(ctx.cfg, imported)
			if !importKeep && !importDelete {
				extra = append(extra, file)
			}
		}

		switch {
		case importKeep:
			warn("%s still holds the plaintext values (--keep)", file)
		case importDelete:
			if err := os.Remove(file); err != nil {
				return err
			}
			success("Deleted %s", file)
		default:
			f.Remove(imported)
			st, err := os.Stat(file)
			if err != nil {
				return err
			}
			if err := utils.WriteFileAtomic(file, []byte(f.String()), st.Mode().Perm()); err != nil {
				return err
			}
			success("Removed %d secret(s) from %s; its other settings are unchanged", len(imported), file)
		}

		if ctx.cfg != nil && !noDeclare {
			if err := saveConfig(ctx.cfg, extra...); err != nil {
				return err
			}
			success("Declared %s in %s", strings.Join(imported, ", "), project.FileName)
		} else if ctx.cfg == nil {
			warn("no %s here: the keys weren't declared, so `cloak run` won't inject them until you `cloak declare` them", project.FileName)
		}
		plain("Old copies may remain in backups, editor history or git history; `cloak scan --history` checks git.")
		return nil
	},
}

// declareKeys adds plain declarations for keys that aren't declared yet
func declareKeys(cfg *project.Config, keys []string) {
	for _, k := range keys {
		if _, ok := cfg.Secrets.Get(k); !ok {
			cfg.Set(project.Secret{Name: k})
		}
	}
	if cfg.Secrets == nil {
		cfg.Secrets = project.Secrets{}
	}
}

// chooseImportKeys applies --keys/--all/--detect or asks the user
func chooseImportKeys(file string, candidates []dotenv.Line) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	for _, e := range candidates {
		if !seen[e.Key] {
			seen[e.Key] = true
			names = append(names, e.Key)
		}
	}
	detected := map[string]bool{}
	var detectedNames []string
	for _, fnd := range scan.Content(file, renderLines(candidates)) {
		if !detected[fnd.Key] {
			detected[fnd.Key] = true
			detectedNames = append(detectedNames, fnd.Key)
		}
	}

	switch {
	case len(importKeys) > 0:
		for _, k := range importKeys {
			if !seen[k] {
				return nil, fmt.Errorf("%s is not in %s", k, file)
			}
		}
		return importKeys, nil
	case importAll:
		return names, nil
	case importDetect:
		if len(detectedNames) == 0 {
			info("No values in %s look like secrets", file)
		}
		return detectedNames, nil
	case nonInteractive || !utils.StdinIsTerminal():
		return names, nil
	}

	info("📄 %s has %d value(s):", file, len(names))
	for i, n := range names {
		hint := ""
		if detected[n] {
			hint = utils.Colorize(utils.ColorYellow, "  (looks secret)")
		}
		plain("  %2d. %s%s", i+1, n, hint)
	}
	options := "[a]ll, [s]elect"
	if len(detectedNames) > 0 && len(detectedNames) < len(names) {
		options += fmt.Sprintf(", [d]etected (%d)", len(detectedNames))
	}
	options += " or [c]ancel"
	for {
		answer, err := utils.ReadLine(utils.Colorize(utils.ColorBlue, fmt.Sprintf("Import %s? [a]: ", options)))
		if err != nil {
			return nil, err
		}
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "", "a", "all":
			return names, nil
		case "d", "detected":
			if len(detectedNames) > 0 {
				return detectedNames, nil
			}
		case "c", "cancel", "n", "no":
			return nil, nil
		case "s", "select":
			for {
				in, err := utils.ReadLine(utils.Colorize(utils.ColorBlue, "Keys to import (numbers or names, e.g. 1,3-5,STRIPE_KEY): "))
				if err != nil {
					return nil, err
				}
				keys, err := parseSelection(in, names)
				if err == nil {
					return keys, nil
				}
				printError(err)
			}
		}
	}
}

func renderLines(lines []dotenv.Line) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(dotenv.FormatEntry(l.Key, l.Value, false) + "\n")
	}
	return b.String()
}

// parseSelection turns "1,3-5,KEY" into key names (1-based numbers)
func parseSelection(in string, names []string) ([]string, error) {
	picked := map[string]bool{}
	for _, part := range strings.FieldsFunc(in, func(r rune) bool { return r == ',' || r == ' ' }) {
		if lo, hi, isRange := strings.Cut(part, "-"); isRange {
			a, err1 := strconv.Atoi(lo)
			b, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil || a < 1 || b > len(names) || a > b {
				return nil, fmt.Errorf("invalid range %q (1-%d)", part, len(names))
			}
			for i := a; i <= b; i++ {
				picked[names[i-1]] = true
			}
			continue
		}
		if n, err := strconv.Atoi(part); err == nil {
			if n < 1 || n > len(names) {
				return nil, fmt.Errorf("no key number %d (1-%d)", n, len(names))
			}
			picked[names[n-1]] = true
			continue
		}
		found := false
		for _, name := range names {
			if name == part {
				picked[name], found = true, true
			}
		}
		if !found {
			return nil, fmt.Errorf("%s is not in the file", part)
		}
	}
	if len(picked) == 0 {
		return nil, errors.New("nothing selected")
	}
	var out []string
	for _, n := range names {
		if picked[n] {
			out = append(out, n)
		}
	}
	return out, nil
}

// importValues stores values, asking before overwriting existing different
// ones. It returns the keys that were stored (or already held that value).
func importValues(s *vault.Session, p *vault.Project, env string, values map[string]string, action string) ([]string, error) {
	existing, err := s.Keys(p, env)
	if err != nil {
		return nil, err
	}
	var clash []string
	for _, k := range existing {
		if _, ok := values[k.Key]; ok {
			clash = append(clash, k.Key)
		}
	}
	var same []string
	if len(clash) > 0 {
		current, err := s.Values(p, env, clash, action+" (compare)")
		if err != nil {
			return nil, err
		}
		var changed []string
		for _, k := range clash {
			if current[k] != values[k] {
				changed = append(changed, k)
			} else {
				same = append(same, k)
				delete(values, k)
			}
		}
		if len(changed) > 0 {
			ok, err := confirm(fmt.Sprintf("Overwrite %d existing value(s) in %s/%s (%s)?", len(changed), p.Slug, env, strings.Join(changed, ", ")), false)
			if err != nil {
				return nil, err
			}
			if !ok {
				for _, k := range changed {
					delete(values, k)
				}
				warn("Kept the vault's values for %s; they stay in the file", strings.Join(changed, ", "))
			}
		}
	}
	if len(values) > 0 {
		if err := s.SetValues(p, env, values, action); err != nil {
			return nil, err
		}
		success("Imported %d value(s) into %s/%s", len(values), p.Slug, env)
	}
	done := append(sortedKeys(values), same...)
	sort.Strings(done)
	return done, nil
}

func init() {
	rootCmd.AddCommand(importCmd)
	importCmd.Flags().BoolVar(&importKeep, "keep", false, "leave the file unchanged")
	importCmd.Flags().BoolVar(&importDelete, "delete", false, "delete the file after importing")
	importCmd.Flags().BoolVar(&importAll, "all", false, "import every value without asking")
	importCmd.Flags().BoolVar(&importDetect, "detect", false, "import only values that look like secrets")
	importCmd.Flags().StringSliceVar(&importKeys, "keys", nil, "import only these keys")
	importCmd.Flags().BoolVar(&noDeclare, "no-declare", false, "don't add the keys to .cloak.yaml")
}
