# Command Reference

Every command supports `--help`. Status messages go to stderr; values and generated content go to stdout.

## Global flags

| Flag | Meaning |
| --- | --- |
| `-e, --env <name>` | Environment (default: `CLOAK_ENV`, then `default_env` in `.cloak.yaml`, then `dev`) |
| `-p, --project <slug\|id>` | Work on another project than the one in `.cloak.yaml` |
| `--non-interactive` | Never prompt; authenticate with `CLOAK_USERNAME` / `CLOAK_PASSWORD` |
| `--no-cache` | Ignore and don't update the cached unlock; always ask for the password |

## Environment variables

| Variable | Meaning |
| --- | --- |
| `CLOAK_HOME` | Vault directory (default: user config dir + `/cloak`) |
| `CLOAK_ENV` | Default environment |
| `CLOAK_TTL` | How long an unlock lasts, e.g. `30m` (default `15m`) |
| `CLOAK_USERNAME`, `CLOAK_PASSWORD` | Non-interactive login (never cached) |
| `CLOAK_EXPORT_PASSWORD` | Password for `export-secure`, `decrypt`, `import-secure` |

## Setup

### `cloak setup`
Creates the vault and its first user, an admin. Run once per machine.

### `cloak init [--name N] [--default-env E] [--env-file F...]`
Creates a project and `.cloak.yaml` in the current directory. If `.cloak.yaml` already exists (a cloned repo), the project is created in your vault with the same id.

### `cloak link <project>`
Writes `.cloak.yaml` for an existing project, e.g. in a second checkout.

### `.cloak.yaml`

```yaml
project: 01JDX4K8Z3QWB0V6Y7N2M5P9RT   # ULID: the project's identity
name: my-app                           # display only
default_env: dev
env_files: [.env, apps/web/.env]       # files whose cloak:// references `run` resolves
```

Cloak looks for `.cloak.yaml` in the current directory and its parents, so it works from subdirectories of a monorepo.

## Running

### `cloak run [--only K,...] [--mask] [-q] -- <command> [args]`
Injects the current environment's values plus resolved references from `env_files`, then runs the command. Exit codes pass through. Flags after the command belong to the command.

### `cloak inject [-i template] [-o output] [-f]`
Replaces `cloak://` references anywhere in a text file. Reads stdin and writes stdout by default.

## Values

| Command | Notes |
| --- | --- |
| `cloak set KEY` | Prompts without echo; piped stdin works too: `cat key.pem \| cloak set TLS_KEY` |
| `cloak set KEY VALUE` / `cloak set K1=V1 K2=V2` | Values on the command line end up in shell history |
| `cloak get KEY` | Prints the raw value |
| `cloak list [--reveal]` | Keys, last update and author |
| `cloak unset KEY...` | Deletes values; history is kept |
| `cloak history KEY [--reveal]` | Every set/unset, newest first |
| `cloak envs` | Environments with key counts (`*` = current) |

## Files

### `cloak import <file> [--keep | --delete]`
Stores every non-reference value from a `.env` file. By default the file is rewritten in place with `KEY="cloak://KEY"` references, keeping comments and layout. If a key already exists with a different value, you're asked before it's overwritten.

### `cloak export <file> [--only K,...] [-f]`
Writes plaintext values to `<file>` with `0600` permissions and warns if git doesn't ignore it.

### `cloak export-secure <file> [--only K,...] [--hint H] [--note N] [-f]`
Writes `<file>.encrypted` and `<file>.meta`, protected by an export password you choose.

### `cloak decrypt <file> [-o out|-] [-f]`
Reads `<file>.encrypted` (`.meta` is used for the hint and checksum) and writes `<file>`. It needs only the export password, not a cloak account.

### `cloak import-secure <file>`
Decrypts `<file>.encrypted` in memory and imports it into the current project. The environment comes from `--env`, otherwise from the export's metadata.

## Unlocking

| Command | Notes |
| --- | --- |
| `cloak unlock [--ttl 30m]` | Ask for the password now and cache it for this terminal |
| `cloak lock` | Forget this terminal's unlock |
| `cloak lock --all` | Forget every unlock |
| `cloak status` | Vault path, unlock state, current project and environment |

## Users and access

| Command | Who |
| --- | --- |
| `cloak user add <name> [--admin]` | admins |
| `cloak user list` | admins |
| `cloak user remove <name>` | admins (refuses if they are a project's only owner) |
| `cloak passwd` | anyone (always asks for the current password) |
| `cloak access list` | members |
| `cloak access grant <user> [-r viewer\|editor\|owner]` | owners |
| `cloak access revoke <user>` | owners (rotates the project key) |
| `cloak access rotate` | owners |
| `cloak project list` | anyone |
| `cloak project rename <name>` | owners |
| `cloak project delete` | owners |
| `cloak audit [-n 50] [--all]` | admins see everything; others see their own actions and their projects |

## Hygiene

### `cloak scan [dir] [--history] [--strict]`
Finds `.env` files with plaintext secrets (known credential formats, URLs with passwords, secret-looking keys, high-entropy values). It also lists env files tracked by git and, with `--history`, env files that were ever committed. `--strict` exits 1 when anything is found.

### `cloak hook install [--force]`
Adds `cloak hook pre-commit` to `.git/hooks/pre-commit`, appending to an existing hook unless `--force` is given. The hook blocks commits whose staged env files contain plaintext secrets.

## `cloak manage`

A terminal UI: projects → environments → keys. Values stay hidden until revealed (`r`, audited); `a` adds, `e` edits, `d` deletes, `n` creates an environment and `m` shows members. It closes itself after the unlock TTL without a keypress.
