# 🧥 Cloak

**Cloak** keeps your project's secrets out of `.env` files. Values live in an encrypted local vault; your `.env` holds references that are safe to commit, and cloak injects the real values when you run your app.

```bash
# .env (commit it)
DATABASE_URL="cloak://DATABASE_URL"
STRIPE_KEY="cloak://STRIPE_KEY"
```

```bash
cloak run -- npm run dev
```

No plaintext `.env` for packages, AI coding agents, screen shares or backups to pick up.

---

## ✨ Why Cloak?

- **🔒 Encrypted at rest**: every value is sealed with XChaCha20-Poly1305 and bound to its project, environment and key, so a value copied or swapped inside the database fails to decrypt.
- **🤖 Unlocks stay with your terminal**: you type a username and password and the unlock is cached for 15 minutes, **only in that terminal**. AI agents, editors and background jobs have no terminal, so they always get "locked".
- **🔑 Real access control**: each project key is wrapped separately for each member. Without a wrapped copy you can't decrypt anything, whatever the database says. Revoking access rotates the key.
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
- [References](#-references)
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
cloak import .env          # .env now contains cloak:// references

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

```bash
curl -sSL https://raw.githubusercontent.com/MayR-Labs/cloak-go/main/install.sh | bash
```

The script detects your OS and CPU, downloads the latest release, verifies its SHA-256 checksum and installs it to `/usr/local/bin`. Set `INSTALL_DIR` to install somewhere else:

```bash
curl -sSL https://raw.githubusercontent.com/MayR-Labs/cloak-go/main/install.sh | INSTALL_DIR="$HOME/.local/bin" bash
```

On Windows, download `cloak-windows-amd64.exe` from the releases page. You can also download a binary from [Releases](https://github.com/MayR-Labs/cloak-go/releases) and verify its build provenance:

```bash
gh attestation verify cloak-darwin-arm64 --repo MayR-Labs/cloak-go
```

Or build from source (Go 1.26+):

```bash
git clone https://github.com/MayR-Labs/cloak-go && cd cloak-go
go build -o cloak . && sudo mv cloak /usr/local/bin/
```

---

## 🧠 How It Works

```
password ──Argon2id──▶ key that unlocks your private key (X25519)
your public key ──sealed box──▶ project key (one wrapped copy per member)
project key ──XChaCha20-Poly1305──▶ each value (bound to project + env + key)
```

- **Vault**: a SQLite database in your user config directory (`~/Library/Application Support/cloak` on macOS, `~/.config/cloak` on Linux, `%AppData%\cloak` on Windows; override with `CLOAK_HOME`). It has `0600` permissions and holds only ciphertext, wrapped keys and metadata.
- **Project file**: `.cloak.yaml` holds the project's ULID, name, default environment and which env files contain references. It contains no secrets.
- **Unlock agent**: a short-lived background process (like `ssh-agent`) that caches your unlocked private key. It reads the caller's controlling terminal from the kernel and only serves the terminal you typed your password in. It exits on its own once nothing is unlocked.
- **`cloak run`**: injects the current environment's values, plus any `cloak://` references in your env files, as environment variables. Loaders like dotenv, Next.js and Vite don't override existing env vars, so `.env` can keep the references.

---

## 📖 Commands

| Command | What it does |
| --- | --- |
| `cloak setup` | Create the vault and its first (admin) user |
| `cloak init` / `cloak link <project>` | Link this directory to a new / existing project |
| `cloak run -- <cmd>` | Run a command with secrets injected (`--mask` hides them in output, `--only KEY`) |
| `cloak set KEY` | Store a value (prompted without echo; also `KEY=VALUE` or stdin) |
| `cloak get KEY` | Print one value |
| `cloak list [--reveal]` | List keys in the current environment |
| `cloak unset KEY` | Delete a value (history is kept) |
| `cloak history KEY` | Every change to a key |
| `cloak envs` | List environments |
| `cloak import <file>` | Move a plaintext `.env` into the vault and rewrite it with references |
| `cloak export <file>` | Write values to a plaintext `.env` file (0600) |
| `cloak export-secure <file>` | Write `<file>.encrypted` + `<file>.meta`, protected by an export password |
| `cloak decrypt <file>` | Turn `<file>.encrypted` back into `<file>` (needs only the export password) |
| `cloak import-secure <file>` | Import `<file>.encrypted` into the current project |
| `cloak inject -i tpl -o out` | Fill `cloak://` references in any template |
| `cloak manage` | Terminal UI for projects, environments and values |
| `cloak unlock [--ttl 30m]` / `cloak lock [--all]` / `cloak status` | Manage the cached unlock |
| `cloak user add/list/remove`, `cloak passwd` | Users (admins) and your password |
| `cloak access list/grant/revoke/rotate` | Project members and key rotation (owners) |
| `cloak project list/rename/delete` | Projects |
| `cloak audit [--all]` | Who read or changed what, and when |
| `cloak scan [--history]` | Find plaintext secrets in `.env` files and git history |
| `cloak hook install` | Pre-commit hook that blocks plaintext secrets |

Global flags: `-e/--env`, `-p/--project`, `--non-interactive`, `--no-cache`. See [docs/commands.md](docs/commands.md) for details.

---

## 🔗 References

```bash
DATABASE_URL="cloak://DATABASE_URL"                     # current project and environment
GITHUB_TOKEN="cloak://@shared/GITHUB_TOKEN"             # another project (slug or id)
STAGING_API="cloak://API_URL?env=staging"               # another environment
DB_FOR_CI="cloak://@shared/DATABASE_URL?env=ci"         # both
```

The environment is chosen by `--env`, then `CLOAK_ENV`, then `default_env` in `.cloak.yaml`, then `dev`.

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
