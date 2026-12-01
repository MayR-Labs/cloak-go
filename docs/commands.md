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
env_files: [.env, apps/web/.env]       # files that get the managed comment (default .env)
secrets:                               # what `cloak run` injects, sorted by name
  DATABASE_URL:                        # same key, this project, required
  GITHUB_TOKEN: "@global/GITHUB_TOKEN" # shorthand for { from: ... }
  STAGING_API: "@env:staging/API_URL"
  SENTRY_DSN: { optional: true }
  ANALYTICS_KEY:
    from: "@global/ANALYTICS_KEY"
    optional: true
```

Cloak looks for `.cloak.yaml` in the current directory and its parents, so it works from subdirectories of a monorepo. When cloak edits it, comments and unknown keys are kept.

**Sources** are one of:

| Source | Value |
| --- | --- |
| *(none)* / `KEY` | the same key in this project and the current environment |
| `@global/KEY` | one of your global values (`cloak globals`) |
| `@env:name/KEY` | this project, environment `name` |

Other projects can't be referenced here, so a project never depends on another one existing. Link their values in `cloak manage` instead (enter `@@` as a value).

**Managed comment.** Each existing file in `env_files` starts with a block that cloak keeps in sync with `secrets` (sorted):

```bash
# Cloak Managed Secrets
# The below keys are managed by cloak: see .cloak.yaml
# DATABASE_URL
# STRIPE_KEY
```

### `cloak declare KEY... [--from SRC] [--optional]` / `cloak undeclare KEY...`
Add or remove entries in `secrets` and refresh the managed comment. No password needed; values in the vault aren't touched.

### `cloak check [--fix]`
For the current environment, shows each declared secret as set (✓), missing (✗) or optional and unset (–), without decrypting anything. It also lists vault values nobody declared, leftover v0.1 references and out-of-date managed comments (`--fix` rewrites them). It exits 1 when a required secret is missing.

### `cloak migrate [--yes]`
Upgrades a v0.1 project, whose `.env` holds `KEY="cloak://..."` lines:
- Each line becomes a declaration (environment sources are kept).
- References to other projects (`cloak://@api/KEY`) become linked values in the current environment.
- The lines are removed from `.env` and the managed comment is added.
- It offers to declare vault values that no reference used, since v0.1 injected everything.

## Globals

| Command | Notes |
| --- | --- |
| `cloak globals` / `cloak globals list [--reveal]` | Your global values |
| `cloak globals set KEY [VALUE]` / `KEY=VALUE...` | Prompts without echo when VALUE is omitted |
| `cloak globals get KEY` | Print one |
| `cloak globals unset KEY...` | Delete; projects using `@global/KEY` then report it missing |

Globals are per user and have no environments. Projects use them through `@global/KEY` in `.cloak.yaml`, or by linking in `cloak manage`.

## Running

### `cloak run [--only K,...] [--mask] [-q] -- <command> [args]`
Resolves the declared secrets for the current environment and runs the command with them as environment variables. Only declared keys are injected. If a required one isn't set, the command doesn't start and the missing keys are listed. Exit codes pass through. Flags after the command belong to the command.

### `cloak inject [-i template] [-o output] [-f]`
Replaces `cloak://` references anywhere in a text file: `cloak://KEY`, `cloak://@global/KEY`, `cloak://@env:staging/KEY`. The v0.1 form `cloak://KEY?env=name` still works, with a deprecation warning. Reads stdin and writes stdout by default.

## Values

| Command | Notes |
| --- | --- |
| `cloak set KEY` | Prompts without echo; piped stdin works too: `cat key.pem \| cloak set TLS_KEY`. New keys are declared (`--no-declare` to skip) |
| `cloak set KEY VALUE` / `cloak set K1=V1 K2=V2` | Values on the command line end up in shell history |
| `cloak get KEY` | Prints the raw value |
| `cloak list [--reveal]` | Keys, last update and author |
| `cloak unset KEY...` | Deletes values; history is kept. The key is undeclared once no environment has it (`--no-declare` to skip) |
| `cloak history KEY [--reveal]` | Every set/unset, newest first |
| `cloak envs` | Environments with key counts (`*` = current) |

## Files

### `cloak import <file> [--all | --detect | --keys K,...] [--keep | --delete] [--no-declare]`
Moves secrets from a `.env` file into the vault. Without a selection flag you're asked:

```
📄 .env has 4 value(s):
   1. APP_NAME
   2. PORT
   3. DATABASE_URL  (looks secret)
   4. STRIPE_KEY  (looks secret)
Import [a]ll, [s]elect, [d]etected (2) or [c]ancel? [a]: s
Keys to import (numbers or names, e.g. 1,3-5,STRIPE_KEY): 3-4
```

The chosen lines are removed from the file (everything else, comments included, stays). The keys are declared in `.cloak.yaml`, and the managed comment is added at the top of the file. If a key already exists in the vault with a different value, you're asked before it's overwritten. `--keep` leaves the file untouched and `--delete` removes it. In `--non-interactive` mode or with piped input, everything is imported.

### `cloak export <file> [--all] [--only K,...] [-f]`
Writes the declared secrets (with `--all`: every value in the environment) to `<file>` with `0600` permissions, and warns if git doesn't ignore it.

### `cloak export-secure <file> [--all] [--only K,...] [--hint H] [--note N] [-f]`
Writes `<file>.encrypted` and `<file>.meta`, protected by an export password you choose. It exports the declared secrets, or every value with `--all`.

### `cloak decrypt <file> [-o out|-] [-f]`
Reads `<file>.encrypted` (`.meta` is used for the hint and checksum) and writes `<file>`. It needs only the export password, not a cloak account.

### `cloak import-secure <file> [--no-declare]`
Decrypts `<file>.encrypted` in memory and imports it into the current project, declaring any keys that aren't declared yet. The environment comes from `--env`, otherwise from the export's metadata.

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

A terminal UI: 🌐 Globals and projects → environments → keys. Values stay hidden until revealed (`r`, audited); `a` adds, `e` edits, `d` deletes, `n` creates an environment and `m` shows members. It closes itself after the unlock TTL without a keypress.

- **Use global or custom:** adding or editing a key that also exists as a global asks whether to use the global (a link) or enter a custom value.
- **`@@` links a value:** enter `@@` as a value, then pick the project (or Globals), the environment and the key. The key then shows `→ api/dev/DB_URL` and always reads its source, so changing the original changes it everywhere.
- Keys added or linked for the current directory's project are declared in `.cloak.yaml`.
