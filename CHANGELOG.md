# Changelog

## v0.1.0 (unreleased)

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
