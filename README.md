# 🧥 Cloak

**Cloak** keeps your project's secrets out of `.env` files. Values live in an encrypted local vault, `.cloak.yaml` declares which secrets the project needs, and cloak injects them when you run your app.

```yaml
# .cloak.yaml (commit it: no secrets inside)
project: 01JDX4K8Z3QWB0V6Y7N2M5P9RT
name: my-app
secrets:
  DATABASE_URL:
  STRIPE_KEY:
  GITHUB_TOKEN: "@global/GITHUB_TOKEN"
```

```bash
# .env keeps only non-secret settings
# Cloak Managed Secrets
# The below keys are managed by cloak: see .cloak.yaml
# DATABASE_URL
# GITHUB_TOKEN
# STRIPE_KEY

APP_NAME=my-app
PORT=3000
```

```bash
cloak run -- npm run dev
```

No plaintext secrets for packages, AI coding agents, screen shares or backups to pick up.

---

## ✨ Why Cloak?

- **🔒 Encrypted at rest**: every value is sealed with XChaCha20-Poly1305 and bound to its project, environment and key, so a value copied or swapped inside the database fails to decrypt.
- **🤖 Unlocks stay with your terminal**: you type a username and password and the unlock is cached for 15 minutes, **only in that terminal**. AI agents, editors and background jobs have no terminal, so they always get "locked".
- **🔑 Real access control**: each project key is wrapped separately for each member. Without a wrapped copy you can't decrypt anything, whatever the database says. Revoking access rotates the key.
- **📜 Declared, not guessed**: `.cloak.yaml` lists exactly what a project needs. `cloak run` injects only those keys and refuses to start if a required one is missing; `cloak check` shows what's set.
- **🌐 Globals and links**: set a token once as a global, or link a value from another project in `cloak manage` (`@@`); change it in one place and every project follows.
- **🧭 No name collisions**: projects are identified by a ULID in `.cloak.yaml`. Two projects called `api`, moved folders, clones and worktrees all just work.
- **📦 Share safely**: `cloak export-secure` writes a password-protected export a teammate can import or decrypt.
- **🕵️ Audit log**: every read, run, export and change is recorded.
- **🧹 Leak prevention**: `cloak scan` finds plaintext secrets, and the pre-commit hook blocks them.
- **🚀 Single binary**: pure Go (no cgo), for macOS, Linux and Windows.

---

## 📋 Table of Contents

- [Quick Start](#-quick-start)
- [Installation](#-installation)
- [How It Works](#-how-it-works)
- [Commands](#-commands)
- [Declaring Secrets](#-declaring-secrets)
- [Globals and Linked Values](#-globals-and-linked-values)
- [Teams and Sharing](#-teams-and-sharing)
- [Security](#-security)
- [Development](#-development)

---

## 🚀 Quick Start

```bash
# 1. Create your vault and admin user (once per machine)
cloak setup

# 2. Link a project directory (writes .cloak.yaml; commit it)
cd my-app
cloak init

# 3. Move your existing secrets into the vault
cloak import .env          # asks: import all, or select keys
                           # those lines leave .env and get declared in .cloak.yaml

# 4. Run your app
cloak run -- npm run dev
```

The first command that needs secrets asks for your username and password, then remembers the unlock in that terminal for 15 minutes:

```
🔐 Cloak vault is locked
👤 Username [alice]:
🔑 Password:
🔓 Unlocked as alice for 15m0s in this terminal (`cloak lock` to forget)
🧥 Injecting 6 secret(s) from my-app/dev
```

---

## 🔧 Installation

### Package managers

| With | Run |
|---|---|
| **Homebrew** (macOS, Linux) | `brew install mayr-labs/tap/cloak` |
| **winget** (Windows) | `winget install MayRLabs.Cloak` |
| **Go** 1.26+ | `go install github.com/MayR-Labs/cloak-go/cmd/cloak@latest` |

With **Scoop** (Windows):

```powershell
scoop bucket add mayr-labs https://github.com/MayR-Labs/scoop-bucket
scoop install cloak
```

### Install script (Linux, macOS)

```bash
curl -sSL https://raw.githubusercontent.com/MayR-Labs/cloak-go/main/install.sh | bash
```

The script detects your OS and CPU, downloads the latest release, verifies its SHA-256 checksum and installs it to `/usr/local/bin`. Set `INSTALL_DIR` to install somewhere else:

```bash
curl -sSL https://raw.githubusercontent.com/MayR-Labs/cloak-go/main/install.sh | INSTALL_DIR="$HOME/.local/bin" bash
```

### Download a binary

Every [release](https://github.com/MayR-Labs/cloak-go/releases) has binaries for Linux, macOS and Windows, on x64 and ARM64. Check a download's build provenance with the GitHub CLI:

```bash
gh attestation verify cloak-darwin-arm64 --repo MayR-Labs/cloak-go
```

### Build from source

```bash
git clone https://github.com/MayR-Labs/cloak-go && cd cloak-go
go build -o cloak ./cmd/cloak && sudo mv cloak /usr/local/bin/
```

### Verify the installation

```bash
cloak --version
```

---

## 🧠 How It Works

```
password ──Argon2id──▶ key that unlocks your private key (X25519)
your public key ──sealed box──▶ project key (one wrapped copy per member)
project key ──XChaCha20-Poly1305──▶ each value (bound to project + env + key)
```

- **Vault**: a SQLite database in your user config directory (`~/Library/Application Support/cloak` on macOS, `~/.config/cloak` on Linux, `%AppData%\cloak` on Windows; override with `CLOAK_HOME`). It has `0600` permissions and holds only ciphertext, wrapped keys and metadata.
- **Project file**: `.cloak.yaml` holds the project's ULID, name, default environment and the `secrets` it needs. It contains no secrets.
- **Managed comment**: env files listed in `env_files` (default `.env`) get a sorted `# Cloak Managed Secrets` comment at the top that cloak keeps in sync, so anyone opening `.env` knows where the secrets went.
- **Unlock agent**: a short-lived background process (like `ssh-agent`) that caches your unlocked private key. It reads the caller's controlling terminal from the kernel and only serves the terminal you typed your password in. It exits on its own once nothing is unlocked.
- **`cloak run`**: resolves the declared secrets for the current environment and passes them to the command as environment variables. Undeclared vault values are not injected. Loaders like dotenv, Next.js and Vite don't override existing env vars, so the rest of `.env` still loads normally.

---

## 📖 Commands

| Command | What it does |
| --- | --- |
| `cloak setup` | Create the vault and its first (admin) user |
| `cloak init` / `cloak link <project>` | Link this directory to a new / existing project |
| `cloak run -- <cmd>` | Run a command with the declared secrets injected (`--mask` hides them in output, `--only KEY`) |
| `cloak check [--fix]` | Is every declared secret set? Also lists undeclared vault values |
| `cloak declare KEY [--from SRC] [--optional]` / `cloak undeclare KEY` | Edit the `secrets` section (no password needed) |
| `cloak set KEY` | Store a value and declare it (prompted without echo; also `KEY=VALUE` or stdin) |
| `cloak get KEY` | Print one value |
| `cloak list [--reveal]` | List keys in the current environment |
| `cloak unset KEY` | Delete a value (history is kept); undeclared once no environment has it |
| `cloak history KEY` | Every change to a key |
| `cloak envs` | List environments |
| `cloak import <file>` | Move secrets from a `.env` into the vault (all, `--keys`, `--detect` or pick interactively) |
| `cloak migrate` | Upgrade a v0.1 project (`cloak://` lines in `.env`) to declared secrets |
| `cloak export <file> [--all]` | Write declared secrets (or every value) to a plaintext `.env` file (0600) |
| `cloak export-secure <file>` | Write `<file>.encrypted` + `<file>.meta`, protected by an export password |
| `cloak decrypt <file>` | Turn `<file>.encrypted` back into `<file>` (needs only the export password) |
| `cloak import-secure <file>` | Import `<file>.encrypted` into the current project |
| `cloak inject -i tpl -o out` | Fill `cloak://` references in any template |
| `cloak manage` | Terminal UI for globals, projects, environments and values; enter `@@` as a value to link it |
| `cloak unlock [--ttl 30m]` / `cloak lock [--all]` / `cloak status` | Manage the cached unlock |
| `cloak user add/list/remove`, `cloak passwd` | Users (admins) and your password |
| `cloak access list/grant/revoke/rotate` | Project members and key rotation (owners) |
| `cloak globals [set/get/unset/list]` | Your global values, usable by every project (`@global/KEY`) |
| `cloak project list/rename/delete` | Projects |
| `cloak audit [--all]` | Who read or changed what, and when |
| `cloak scan [--history]` | Find plaintext secrets in `.env` files and git history |
| `cloak hook install` | Pre-commit hook that blocks plaintext secrets |

Global flags: `-e/--env`, `-p/--project`, `--non-interactive`, `--no-cache`. See [docs/commands.md](docs/commands.md) for details.

---

## 📜 Declaring Secrets

```yaml
secrets:
  DATABASE_URL:                                # same key, this project, required
  STRIPE_KEY:
  GITHUB_TOKEN: "@global/GITHUB_TOKEN"         # one of your global values
  STAGING_API: "@env:staging/API_URL"          # this project's staging environment, renamed
  SENTRY_DSN: { optional: true }               # skipped when not set
  ANALYTICS_KEY:                               # a global AND optional
    from: "@global/ANALYTICS_KEY"
    optional: true
```

- The key on the left is the variable your command receives; `from` says where the value lives: the same key (default), `@global/KEY` or `@env:name/KEY`.
- `.cloak.yaml` never references other projects, so a project doesn't depend on another one existing. To reuse a value from another project, [link it](#-globals-and-linked-values).
- Required secrets that aren't set stop `cloak run` before your app starts. `cloak check` lists them.
- `cloak import`, `cloak set`, `cloak declare` and `cloak manage` keep this section (and the managed comment in `.env`) up to date, so you rarely edit it by hand.
- The current environment is chosen by `--env`, then `CLOAK_ENV`, then `default_env` in `.cloak.yaml`, then `dev`.

**Templates.** `cloak inject` fills the same paths with a `cloak://` prefix in any file: `cloak://DATABASE_URL`, `cloak://@global/GITHUB_TOKEN`, `cloak://@env:ci/API_URL`.

---

## 🌐 Globals and Linked Values

**Globals** are your values that every project can use: set `GITHUB_TOKEN` once instead of in each project.

```bash
cloak globals set GITHUB_TOKEN                             # prompts without echo
cloak declare GITHUB_TOKEN --from @global/GITHUB_TOKEN     # use it in a project
```

Globals are per user (each account on a machine has its own) and have no environments. In `cloak manage` they're the first entry, 🌐 Globals. When you add a key in a project that also exists as a global, you're asked whether to **use the global** or **enter a custom value**.

**Linked values** reuse a value from another project or environment. In `cloak manage`, enter `@@` as the value, then pick the project (or Globals), the environment and the key:

```
DATABASE_URL  ••••••••  → api/dev/DB_URL
GITHUB_TOKEN  ••••••••  → globals/GITHUB_TOKEN
```

A link always reads its source, so changing the original changes it everywhere. Links live in your vault, not in `.cloak.yaml`. If the source is deleted, or you lose access to it, `cloak run` and `cloak check` say exactly which link broke.

**Upgrading from v0.1.** Projects whose `.env` holds `KEY="cloak://KEY"` lines: run `cloak migrate` once. It declares each reference, turns references to other projects into linked values, removes the lines and adds the managed comment.

---

## 👥 Teams and Sharing

Cloak is local-first. Teammates share secrets with an encrypted export:

```bash
# You
cloak export-secure .env.local --hint "team password manager, 'my-app dev'"
# send .env.local.encrypted + .env.local.meta; share the password separately

# Teammate (with .cloak.yaml from the repo)
cloak init                         # creates the project in their vault with the same id
cloak import-secure .env.local     # or: cloak decrypt .env.local
cloak check                        # confirms every declared secret is set
```

Several people on one machine can have their own accounts. Roles are `viewer` (read, run, export), `editor` (+ set, unset, import) and `owner` (+ manage access, rotate keys, delete).

---

## 🛡️ Security

Read [docs/security.md](docs/security.md) for the full threat model. In short:

- **Protects against**: plaintext secrets on disk, accidental commits, tools and AI agents reading `.env` files, file-scanning malware, and secrets leaking through backups or screen shares.
- **Doesn't protect against**: code running inside the process you start with `cloak run` (it can read its own environment), or someone with your password, or malware already running in your unlocked terminal.
- **There is no password recovery.** Keep your password in a password manager.

---

## 🛠️ Development

```bash
go build -o cloak .                          # build
go test -race ./...                          # unit tests
./scripts/smoke.sh                           # end-to-end test against a throwaway vault
export CLOAK_HOME="$(mktemp -d)/cloak-home"  # sandbox vault for trying things by hand
```

To release, push a version tag (`git tag -a v0.1.0 -m v0.1.0 && git push origin v0.1.0`). The Release workflow builds, signs and publishes the binaries that the curl installer downloads.

See [docs/development.md](docs/development.md) for local testing (including the terminal-bound unlock), CI and releasing.

Layout: `cmd/` holds thin Cobra commands, and `internal/` holds the logic (`crypto`, `store`, `vault`, `agent`, `dotenv`, `project`, `scan`, `redact`, `tui`).

## 📄 License

MIT © [MayR Labs](https://mayrlabs.com)
