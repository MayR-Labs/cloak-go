# Instructions for AI assistants working on Cloak

## Project overview

Cloak is a Go CLI that keeps secrets in an encrypted local vault instead of plaintext `.env` files. `.cloak.yaml` declares the secrets a project needs (`secrets:` map); `cloak run` injects exactly those at runtime. `.env` keeps non-secret settings plus a managed comment listing the declared keys. See README.md and docs/security.md.

## Architecture

```
cloak-go/
├── cmd/                 # Cobra commands only: parse flags, call internal/, print
│   ├── root.go          # root command, global flags, exit codes
│   ├── session.go       # unlock flow (agent → prompt), project/env resolution
│   ├── resolve.go       # declared-secret and cloak:// resolution shared by run/export/inject/check
│   ├── declare.go       # declare/undeclare, saveConfig + managed .env comment sync
│   └── ...              # one file per command group
├── internal/
│   ├── crypto/          # Argon2id, XChaCha20-Poly1305, sealed boxes, export file format
│   ├── store/           # SQLite schema + migrations (PRAGMA user_version); no crypto
│   ├── vault/           # users, sessions, projects, values, RBAC, audit
│   ├── agent/           # terminal-bound unlock agent (server, client, peer lookup)
│   ├── dotenv/          # .env parse/render, cloak:// refs
│   ├── project/         # .cloak.yaml
│   ├── scan/            # plaintext secret detection, git checks
│   ├── redact/          # output masking for `run --mask`
│   ├── tui/             # `cloak manage` (x/term + ANSI, no TUI framework)
│   ├── paths/           # data dir, socket path
│   ├── ulid/            # ULID generation
│   └── utils/           # prompts, colors, atomic writes (shared with secureflow)
└── main.go
```

## Rules

- **Never** log, print or store plaintext values except where the user asked (`get`, `export`, `decrypt`, `--reveal`).
- Every value ciphertext uses `valueAD(projectID, env, key)` as associated data. Keep it that way, and re-encrypt on any change to that context.
- Read access must stay cryptographic (wrapped project keys). Don't add code paths that bypass `Session.dek`.
- Every read or change of secrets calls `Session.audit` with a useful reason.
- Any change to `cfg.Secrets` is saved with `saveConfig`, which also refreshes the managed comment in env files.
- `cloak run` injects declared secrets only; never fall back to "everything in the vault".
- `.cloak.yaml` sources are only `KEY`, `@global/KEY` and `@env:name/KEY`. Never add references to other projects there; cross-project reuse is a vault link (`Session.SetLink`).
- Links and values share `env_values`; always use `rowAD(..., isLink)` and read through `valuesDepth`/`Exists` so links are followed.
- Status output goes to **stderr**; stdout is reserved for values and generated content.
- Plaintext files are written with `utils.WriteFileAtomic(..., 0o600)`.
- Schema changes are new entries appended to `migrations` in internal/store; never edit an applied migration.
- Don't add a dependency that runs code at init (e.g. Bubble Tea v1 queries the terminal in `init()`, which would affect `cloak run`).
- Keep dependencies minimal and pure Go (no cgo) so cross-compiles stay simple.

## Coding standards

- `gofmt`, `go vet`, idiomatic Go; wrap errors with `fmt.Errorf("context: %w", err)`; return errors, don't panic.
- Tests: `go test -race ./...`. Lower `crypto.DefaultKDF` in `TestMain` for speed.
- Emoji + color output via `cmd/output.go` helpers, consistent with secureflow.
- Update README.md, docs/ and CHANGELOG.md with user-visible changes.
