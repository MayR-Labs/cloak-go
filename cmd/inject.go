package cmd

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/utils"
)

var (
	injectIn    string
	injectOut   string
	injectForce bool
)

var injectCmd = &cobra.Command{
	Use:   "inject",
	Short: "Fill cloak:// references in a template (for tools that don't read env vars)",
	Long: `Replaces every cloak:// reference in the input with its value:

  cloak://KEY                this project, current environment
  cloak://@global/KEY        one of your global values
  cloak://@env:staging/KEY   this project, another environment`,
	Example: `  cloak inject -i config.tpl.yaml -o config.yaml
  cloak inject -i docker-compose.tpl.yml | docker compose -f - up`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		var in []byte
		var err error
		if injectIn == "" || injectIn == "-" {
			in, err = io.ReadAll(os.Stdin)
		} else {
			in, err = os.ReadFile(injectIn)
		}
		if err != nil {
			return err
		}
		if injectOut != "" && injectOut != "-" {
			if err := checkOverwrite(injectOut, injectForce); err != nil {
				return err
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
		source := injectIn
		if source == "" {
			source = "stdin"
		}
		out, err := newResolver(s, ctx, "inject "+source).resolveText(string(in))
		if err != nil {
			return err
		}
		if injectOut == "" || injectOut == "-" {
			_, err = fmt.Print(out)
			return err
		}
		if err := utils.WriteFileAtomic(injectOut, []byte(out), 0o600); err != nil {
			return err
		}
		success("Wrote %s", injectOut)
		warnIfNotIgnored(injectOut)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(injectCmd)
	injectCmd.Flags().StringVarP(&injectIn, "in", "i", "", "template file (default stdin)")
	injectCmd.Flags().StringVarP(&injectOut, "out", "o", "", "output file (default stdout)")
	injectCmd.Flags().BoolVarP(&injectForce, "force", "f", false, "overwrite the output file")
}
