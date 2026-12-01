package cmd

import (
	"fmt"
	"os"
	"time"

	"github.com/MayR-Labs/cloak-go/internal/utils"
)

// All status output goes to stderr so stdout stays clean for values,
// `cloak inject -o -` and the wrapped command in `cloak run`.

func info(format string, a ...any) {
	fmt.Fprintln(os.Stderr, utils.Colorize(utils.ColorBlue, fmt.Sprintf(format, a...)))
}

func success(format string, a ...any) {
	fmt.Fprintln(os.Stderr, utils.Colorize(utils.ColorGreen, "✅ "+fmt.Sprintf(format, a...)))
}

func warn(format string, a ...any) {
	fmt.Fprintln(os.Stderr, utils.Colorize(utils.ColorYellow, "⚠️  "+fmt.Sprintf(format, a...)))
}

func printError(err error) {
	fmt.Fprintln(os.Stderr, utils.Colorize(utils.ColorRed, "❌ "+err.Error()))
}

func plain(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return t.Local().Format("2006-01-02")
	}
}

func until(t time.Time) string {
	d := time.Until(t).Round(time.Minute)
	if d < time.Minute {
		return "under a minute"
	}
	return d.String()
}

// confirm asks a yes/no question; in non-interactive mode the answer is def
func confirm(prompt string, def bool) (bool, error) {
	if nonInteractive {
		return def, nil
	}
	return utils.Confirm(utils.Colorize(utils.ColorYellow, prompt+" (y/N): "))
}
