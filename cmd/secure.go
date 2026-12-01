package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/crypto"
	"github.com/MayR-Labs/cloak-go/internal/dotenv"
	"github.com/MayR-Labs/cloak-go/internal/project"
	"github.com/MayR-Labs/cloak-go/internal/utils"
	"github.com/MayR-Labs/cloak-go/internal/vault"
)

// secureMeta is written next to an encrypted export as <file>.meta. It holds
// no values and nothing derived from them, only what's needed to identify
// and verify the export.
type secureMeta struct {
	Format          string           `json:"format"`
	CloakVersion    string           `json:"cloak_version"`
	ProjectID       string           `json:"project_id"`
	ProjectName     string           `json:"project_name"`
	Environment     string           `json:"environment"`
	Keys            []string         `json:"keys"`
	CreatedAt       time.Time        `json:"created_at"`
	CreatedBy       string           `json:"created_by"`
	PasswordHint    string           `json:"password_hint,omitempty"`
	Note            string           `json:"note,omitempty"`
	KDF             crypto.KDFParams `json:"kdf"`
	EncryptedFile   string           `json:"encrypted_file"`
	EncryptedSHA256 string           `json:"encrypted_sha256"`
}

const secureFormat = "cloak-env-v1 (Argon2id + XChaCha20-Poly1305)"

var (
	secureOnly  []string
	secureForce bool
	secureHint  string
	secureNote  string
	secureAll   bool
)

var exportSecureCmd = &cobra.Command{
	Use:   "export-secure <file>",
	Short: "Write an encrypted export (<file>.encrypted + <file>.meta) protected by its own password",
	Long: `Encrypts the declared secrets for the current environment (--all: every
value in it) with a password you choose (not your cloak password) and writes:

  <file>.encrypted   the encrypted .env content
  <file>.meta        JSON metadata: project, environment, key names, checksum

Share both with a teammate and the password through another channel. They can
` + "`cloak import-secure <file>`" + ` into their vault or ` + "`cloak decrypt <file>`" + ` to get the .env.
Set CLOAK_EXPORT_PASSWORD to skip the prompt.`,
	Example: `  cloak export-secure .env.local
  cloak export-secure -e staging --hint "team vault, staging entry" .env.staging`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		plainPath, encPath, metaPath := encryptedPaths(args[0])
		if err := checkOverwrite(encPath, secureForce); err != nil {
			return err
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
		env, err := buildEnv(newResolver(s, ctx, "export-secure "+plainPath), secureOnly, secureAll)
		if err != nil {
			return err
		}

		pw := os.Getenv(ExportPasswordEnvVar)
		if pw == "" {
			if pw, err = newPassword(fmt.Sprintf("🔑 Password for this export (min %d characters): ", vault.MinPasswordLength)); err != nil {
				return err
			}
		}
		hint := secureHint
		if hint == "" && !nonInteractive && os.Getenv(ExportPasswordEnvVar) == "" {
			if hint, err = utils.ReadLine(utils.Colorize(utils.ColorBlue, "💡 (Optional) Password hint: ")); err != nil && !errors.Is(err, utils.ErrNoInput) {
				return err
			}
		}

		header := fmt.Sprintf("Exported by cloak from %s/%s", ctx.p.Slug, ctx.env)
		enc, err := crypto.EncryptFile([]byte(dotenv.Render(header, env)), pw)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(enc)
		meta := secureMeta{
			Format: secureFormat, CloakVersion: Version, ProjectID: ctx.p.ID, ProjectName: ctx.p.Name,
			Environment: ctx.env, Keys: sortedKeys(env), CreatedAt: time.Now().UTC(), CreatedBy: s.Username,
			PasswordHint: hint, Note: secureNote, KDF: crypto.DefaultKDF, EncryptedFile: encPath,
			EncryptedSHA256: hex.EncodeToString(sum[:]),
		}
		metaJSON, err := json.MarshalIndent(meta, "", "  ")
		if err != nil {
			return err
		}
		if err := utils.WriteFileAtomic(encPath, enc, 0o644); err != nil {
			return err
		}
		if err := utils.WriteFileAtomic(metaPath, append(metaJSON, '\n'), 0o644); err != nil {
			return err
		}
		s.Audit("export_secure", ctx.p.ID, ctx.env, "", fmt.Sprintf("%s (%d keys)", encPath, len(env)))
		success("Encrypted %d value(s) to %s", len(env), encPath)
		success("Wrote metadata to %s", metaPath)
		plain("Restore with `cloak import-secure %s` or `cloak decrypt %s`.", plainPath, plainPath)
		return nil
	},
}

// readSecure loads and decrypts an export, verifying its checksum
func readSecure(arg string) (*secureMeta, map[string]string, string, error) {
	plainPath, encPath, metaPath := encryptedPaths(arg)
	enc, err := os.ReadFile(encPath)
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to read %s: %w", encPath, err)
	}
	var meta *secureMeta
	if data, err := os.ReadFile(metaPath); err == nil {
		meta = &secureMeta{}
		if err := json.Unmarshal(data, meta); err != nil {
			return nil, nil, "", fmt.Errorf("invalid %s: %w", metaPath, err)
		}
		sum := sha256.Sum256(enc)
		if meta.EncryptedSHA256 != "" && meta.EncryptedSHA256 != hex.EncodeToString(sum[:]) {
			return nil, nil, "", fmt.Errorf("%s doesn't match the checksum in %s (corrupted or replaced)", encPath, metaPath)
		}
	} else {
		warn("%s not found; skipping checksum verification", metaPath)
	}

	pw := os.Getenv(ExportPasswordEnvVar)
	for attempt := 1; ; attempt++ {
		if pw == "" {
			if nonInteractive {
				return nil, nil, "", fmt.Errorf("password required (set %s)", ExportPasswordEnvVar)
			}
			if meta != nil && meta.PasswordHint != "" {
				plain("💡 Password hint: %s", meta.PasswordHint)
			}
			if pw, err = utils.ReadPassword(utils.Colorize(utils.ColorBlue, fmt.Sprintf("🔑 Password for %s: ", encPath))); err != nil {
				return nil, nil, "", err
			}
		}
		data, err := crypto.DecryptFile(enc, pw)
		if err == nil {
			f, err := dotenv.Parse(string(data))
			if err != nil {
				return nil, nil, "", fmt.Errorf("decrypted content is not a valid .env: %w", err)
			}
			return meta, f.Map(), plainPath, nil
		}
		if !errors.Is(err, crypto.ErrDecrypt) || attempt >= maxLoginAttempts || os.Getenv(ExportPasswordEnvVar) != "" || nonInteractive {
			return nil, nil, "", err
		}
		printError(err)
		pw = ""
	}
}

var decryptOut string

var decryptCmd = &cobra.Command{
	Use:   "decrypt <file>",
	Short: "Decrypt an export-secure file back to a plaintext .env (no vault needed)",
	Long: `Reads <file>.encrypted, asks for the export password and writes <file>
(0600). Only the export password is needed, not a cloak account.`,
	Example: `  cloak decrypt .env.local          # .env.local.encrypted -> .env.local
  cloak decrypt .env.local -o -     # print to stdout`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		plainPath, _, _ := encryptedPaths(args[0])
		out := decryptOut
		if out == "" {
			out = plainPath
		}
		if out != "-" {
			if err := checkOverwrite(out, secureForce); err != nil {
				return err
			}
		}
		meta, values, _, err := readSecure(args[0])
		if err != nil {
			return err
		}
		header := "Decrypted by cloak. PLAINTEXT SECRETS: do not commit; delete when done."
		if meta != nil {
			header = fmt.Sprintf("Decrypted by cloak from %s/%s.\nPLAINTEXT SECRETS: do not commit; delete when done.", meta.ProjectName, meta.Environment)
		}
		content := dotenv.Render(header, values)
		if out == "-" {
			fmt.Print(content)
			return nil
		}
		if err := utils.WriteFileAtomic(out, []byte(content), 0o600); err != nil {
			return err
		}
		success("Decrypted %d value(s) to %s", len(values), out)
		warnIfNotIgnored(out)
		return nil
	},
}

var importSecureCmd = &cobra.Command{
	Use:   "import-secure <file>",
	Short: "Import an export-secure file into the current project's vault",
	Long: `Decrypts <file>.encrypted in memory and stores its values in the current
project. The environment comes from --env, otherwise from the export's metadata.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		meta, values, _, err := readSecure(args[0])
		if err != nil {
			return err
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
		env := ctx.env
		if envFlag == "" && meta != nil && meta.Environment != "" {
			env = meta.Environment
		}
		if err := vault.ValidateEnv(env); err != nil {
			return err
		}
		if meta != nil && meta.ProjectID != ctx.p.ID {
			warn("this export came from project %q (%s); importing into %s", meta.ProjectName, meta.ProjectID, ctx.p.Name)
		}
		imported, err := importValues(s, ctx.p, env, values, "import_secure")
		if err != nil {
			return err
		}
		if ctx.cfg != nil && !noDeclare && len(imported) > 0 {
			before := len(ctx.cfg.Secrets)
			wasNil := ctx.cfg.Secrets == nil
			declareKeys(ctx.cfg, imported)
			if wasNil || len(ctx.cfg.Secrets) != before {
				if err := saveConfig(ctx.cfg); err != nil {
					return err
				}
				success("Declared new keys in %s", project.FileName)
			}
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(exportSecureCmd, decryptCmd, importSecureCmd)
	exportSecureCmd.Flags().StringSliceVar(&secureOnly, "only", nil, "export only these keys")
	exportSecureCmd.Flags().BoolVar(&secureAll, "all", false, "every value in the environment, not just declared secrets")
	exportSecureCmd.Flags().StringVar(&secureHint, "hint", "", "password hint stored in the .meta file")
	exportSecureCmd.Flags().StringVar(&secureNote, "note", "", "free-text note stored in the .meta file")
	for _, c := range []*cobra.Command{exportSecureCmd, decryptCmd} {
		c.Flags().BoolVarP(&secureForce, "force", "f", false, "overwrite existing files")
	}
	importSecureCmd.Flags().BoolVar(&noDeclare, "no-declare", false, "don't add the keys to .cloak.yaml")
	decryptCmd.Flags().StringVarP(&decryptOut, "output", "o", "", "output file, or - for stdout (default: <file>)")
}
