package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/redact"
)

var (
	runOnly  []string
	runMask  bool
	runQuiet bool
)

var runCmd = &cobra.Command{
	Use:   "run [flags] -- <command> [args...]",
	Short: "Run a command with the project's secrets in its environment",
	Long: `Resolves the secrets declared in .cloak.yaml for the current environment
and runs the command with them as environment variables. Only declared keys
are injected; a missing required key stops the command before it starts.
No .env file with real values is written.

Your .env keeps its non-secret settings. Dotenv-style loaders (dotenv,
Next.js, Vite, Rails) don't override variables that are already set, so the
injected secrets win.`,
	Example: `  cloak run -- npm run dev
  cloak run -e staging -- ./deploy.sh
  cloak run --mask -- npm test           # mask secret values in output
  cloak run --only DATABASE_URL -- npx prisma migrate dev`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		env, label, err := collectEnv("run: "+strings.Join(args, " "), runOnly, false)
		if err != nil {
			return err
		}
		if !runQuiet {
			info("🧥 Injecting %d secret(s) from %s", len(env), label)
		}
		return runWithEnv(args, env, runMask)
	},
}

// collectEnv unlocks, resolves values and wipes the session before returning
func collectEnv(reason string, only []string, all bool) (map[string]string, string, error) {
	s, done, err := openSession()
	if err != nil {
		return nil, "", err
	}
	defer done()
	ctx, err := currentProject(s)
	if err != nil {
		return nil, "", err
	}
	env, err := buildEnv(newResolver(s, ctx, reason), only, all)
	if err != nil {
		return nil, "", err
	}
	return env, ctx.p.Slug + "/" + ctx.env, nil
}

func runWithEnv(args []string, secrets map[string]string, mask bool) error {
	path, err := exec.LookPath(args[0])
	if err != nil {
		return fmt.Errorf("command not found: %s", args[0])
	}
	c := exec.Command(path, args[1:]...)
	c.Env = mergeEnv(os.Environ(), secrets)
	c.Stdin = os.Stdin
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	var outW, errW *redact.Writer
	if mask {
		values := make([]string, 0, len(secrets))
		for _, v := range secrets {
			values = append(values, v)
		}
		outW, errW = redact.NewWriter(os.Stdout, values), redact.NewWriter(os.Stderr, values)
		c.Stdout, c.Stderr = outW, errW
	}

	// The child shares our terminal and process group, so it gets Ctrl+C
	// directly; we just stay alive until it exits and pass on other signals.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)

	if err := c.Start(); err != nil {
		return fmt.Errorf("failed to start %s: %w", args[0], err)
	}
	go func() {
		for sig := range sigs {
			if sig == os.Interrupt {
				continue
			}
			_ = c.Process.Signal(sig)
		}
	}()
	err = c.Wait()
	if mask {
		_ = outW.Flush()
		_ = errW.Flush()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code := ee.ExitCode()
		if code < 0 {
			code = 1 // killed by a signal
		}
		return &exitError{code: code}
	}
	return err
}

// mergeEnv overrides base KEY=VALUE pairs with values
func mergeEnv(base []string, values map[string]string) []string {
	out := make([]string, 0, len(base)+len(values))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if _, override := values[k]; !override {
			out = append(out, kv)
		}
	}
	for _, k := range sortedKeys(values) {
		out = append(out, k+"="+values[k])
	}
	return out
}

func init() {
	rootCmd.AddCommand(runCmd)
	runCmd.Flags().SetInterspersed(false) // flags after the command belong to it
	runCmd.Flags().StringSliceVar(&runOnly, "only", nil, "inject only these keys")
	runCmd.Flags().BoolVar(&runMask, "mask", false, "replace secret values in the command's output with ••••••")
	runCmd.Flags().BoolVarP(&runQuiet, "quiet", "q", false, "don't print the injection summary")
}
