# Changelog

## Unreleased

### Security
- **A new terminal can no longer inherit a closed terminal's unlock.** The agent recognised terminals by device number, which the system reuses once a terminal closes, so a terminal opened within the unlock time could read secrets without the password. Unlocks are now tied to the terminal's session as well. After updating, run `cloak agent stop` once so the old agent isn't left running.

### Added
- Install with Homebrew, Scoop or winget. See the README for the commands.
- `go install github.com/MayR-Labs/cloak-go/cmd/cloak@latest`, which installs the binary as `cloak`.
- Windows ARM64 binaries, and an archive for every platform with the licence, README and changelog.

### Changed
- Binaries built with `go install` report the version they were built from in `cloak --version`.

## v0.2.0

### Changed
- **Secrets are declared in `.cloak.yaml`** (a `secrets:` map) instead of `cloak://` lines in `.env`. `.env` keeps its non-secret settings, and a sorted `# Cloak Managed Secrets` comment at its top lists what cloak manages.
- **`cloak run` injects only declared secrets** and refuses to start when a required one is missing. `export` and `export-secure` also use declared secrets; `--all` exports every value.
- **`cloak import`** asks whether to import everything or pick keys (`--all`, `--keys`, `--detect` skip the question). Imported lines are removed from the file and the keys are declared.
- Sources are `KEY`, `@global/KEY` or `@env:name/KEY`. References to other projects (`cloak://@project/KEY`) are no longer supported, so a project never depends on another existing; use linked values instead. In templates, `cloak://KEY?env=name` still works but is deprecated.
- `cloak set` declares new keys; `cloak unset` undeclares a key once no environment has it (`--no-declare` skips both).

### Added
- **Globals**: per-user values every project can use. Manage them with `cloak globals` or in `cloak manage` (🌐 Globals), and use them as `@global/KEY`.
- **Linked values**: enter `@@` as a value in `cloak manage` to link it to a value in another project, environment or your globals. Changing the source changes it everywhere.
- `cloak manage` asks whether to use the global value or a custom one when you add a key that exists as a global. Keys added there are declared in `.cloak.yaml`.
- Optional secrets: `KEY: { optional: true }`, or `{ from: "@global/KEY", optional: true }`.
- `cloak check [--fix]`: declared secrets that are set/missing, undeclared vault values, stale managed comments.
- `cloak declare` / `cloak undeclare` (no password needed).
- `cloak migrate`: upgrades v0.1 projects (references to other projects become linked values).
- `.cloak.yaml` edits keep comments and unknown keys.

### Fixed
- `cloak user remove` failed for users who had created a project.

### Upgrading
Run `cloak migrate` in each v0.1 project. Until then, `cloak run` stops with a message pointing to it.

## v0.1.0

First release.

### Added
- Encrypted local vault (SQLite, pure Go) with envelope encryption: Argon2id → per-user X25519 key → per-project key (sealed box) → XChaCha20-Poly1305 values bound to project, environment and key.
- `cloak setup`, `init`, `link` and `.cloak.yaml` identifying projects by ULID.
- `cloak run` injects secrets as environment variables, with `--mask` output redaction and `--only`.
- `cloak://KEY`, `cloak://@project/KEY` and `?env=` references in env files and templates (`cloak inject`).
- `set`, `get`, `unset`, `list`, `history`, `envs`.
- `import` (rewrites .env with references), `export`, `export-secure` / `decrypt` / `import-secure` (password-protected `<file>.encrypted` + `<file>.meta`).
- Username/password prompts with a terminal-bound unlock agent (15-minute default TTL; macOS and Linux).
- Users and admins, project roles (owner/editor/viewer), grant/revoke with automatic key rotation.
- Audit log, `cloak manage` terminal UI, `cloak scan` and a pre-commit hook.
