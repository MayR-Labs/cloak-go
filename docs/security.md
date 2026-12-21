# Security Model

This document explains what cloak protects, how, and where its limits are.

## Threat model

| Threat | Protected? | How |
| --- | --- | --- |
| Plaintext secrets in `.env` files read by packages, AI agents, file-scanning malware, backups, cloud sync, screen shares | ✅ | `.env` keeps only non-secret settings; secrets are declared in `.cloak.yaml` and exist only encrypted in the vault |
| Secrets committed to git | ✅ | `.cloak.yaml` holds no values; `cloak scan` and the pre-commit hook catch plaintext |
| Someone copying the vault file | ✅ | Every value is encrypted; keys are wrapped under each user's Argon2id-derived key |
| Someone editing the vault file (swapping or copying values between rows, keys or projects) | ✅ detected | Each value's ciphertext is bound to project id, environment and key as AEAD associated data |
| Someone adding themselves to `project_access` in the database | ✅ | Reading requires a wrapped copy of the project key, which only an existing member can create |
| AI agents or other processes without a terminal using your cached unlock | ✅ | The agent serves only the terminal the password was typed in (see below) |
| Code inside the process started by `cloak run` | ❌ | It receives the secrets as environment variables by design |
| Malware running inside your unlocked terminal session | ❌ | It shares your terminal, so it can use the cached unlock until it expires (`cloak lock`, `--no-cache` or a shorter `--ttl` reduce the window) |
| Someone who knows your password | ❌ | |
| Deleting rows or rolling back the vault file | ⚠️ partly | Values that remain still verify; a deleted value or an old copy of the file is not detected |
| A viewer writing values by editing the database directly | ⚠️ | Write roles are enforced by cloak, not cryptography: anyone who can decrypt can also encrypt |

## Key hierarchy

```
password ──Argon2id (t=3, 64 MiB, p=4, 16-byte salt)──▶ KEK
KEK ──XChaCha20-Poly1305 (AD: user id)──▶ user's X25519 private key
user's public key ──NaCl sealed box──▶ project DEK (one copy per member)
project DEK ──XChaCha20-Poly1305 (AD: project id, environment, key)──▶ value
```

- There is no password hash. Logging in means successfully unwrapping your private key; the AEAD tag is the check. Unknown usernames take the same Argon2id time as wrong passwords.
- **Grant** wraps the project key to the new member's public key. **Revoke** deletes their wrapped copy and **rotates** the project key: every value and history entry is re-encrypted and re-wrapped for the remaining members. Revoked users could read every value until then, so rotate important secrets at their source.
- Changing your password re-wraps only your private key; project data is untouched.
- **There is no recovery.** If you forget your password, your private key, and so your access, is gone. Another owner can grant a new account access.

## The unlock agent

Commands that read secrets need your private key. Typing a password every time is safe but tedious, so after a successful login cloak starts a small agent (like `ssh-agent`) that keeps the key in memory for 15 minutes (`--ttl`, `CLOAK_TTL`, at most 12 hours).

What makes it different from `ssh-agent`:

1. **Unlocks are bound to a terminal.** For every connection the agent asks the kernel who is calling (`LOCAL_PEERPID` + `kern.proc.pid` on macOS, `SO_PEERCRED` + `/proc/<pid>/stat` on Linux) and reads that process's controlling terminal and session ID. An unlock made in terminal A is served only to processes in terminal A. The session ID matters because the system reuses a terminal's device number once it closes, so the number alone could hand an unlock to the next terminal opened.
2. **Processes without a terminal never get a key.** AI coding agents, editor integrations, cron jobs and background services usually have no controlling terminal, so they always see "locked" and can't prompt either. To use cloak from them, a human has to supply a password.
3. Both sides check the other is the same OS user. The socket lives in the `0700` cloak directory with `0600` permissions.
4. The agent wipes keys when they expire and exits on its own after two idle minutes with nothing unlocked. `cloak lock --all` wipes every unlock immediately.

On Windows and other platforms without these kernel APIs, the agent is disabled and every command prompts.

If an AI agent runs commands inside your own interactive terminal (sharing its controlling terminal), it can use that terminal's unlock. Run such tools in a separate terminal, or use `cloak lock` before handing over.

## Globals and linked values

- **Globals** are a private store per user, encrypted under its own key wrapped only for that user. Other users on the machine can't read or reference them.
- **Links** are stored like values: the target (project id, environment, key) is encrypted with the linking project's key and bound to the row. A row's link flag is part of the associated data, so turning a link into a plain value (or back) in the database fails to decrypt.
- A link is resolved with the reader's own access. A teammate who can read project A but not project B gets an error for A's values linked to B, not B's value. Chains are limited to 8 links, and cycles are refused.

## Encrypted exports

`cloak export-secure` uses a password you choose for that export, not your cloak password:

```
"CLOAKENC" | version | Argon2id params | 16-byte salt | 24-byte nonce | XChaCha20-Poly1305 ciphertext
```

The whole header is authenticated, so changing the KDF parameters or anything else fails decryption. KDF parameters are bounded when reading, so a hostile file can't force huge memory use. The `.meta` file lists the project, environment and key names, plus a SHA-256 of the encrypted file that `decrypt` and `import-secure` verify. It never contains values or anything derived from them.

## Files and permissions

| File | Permissions |
| --- | --- |
| Vault directory | `0700` |
| `cloak.db` | `0600` (SQLite `secure_delete` is on, so deleted values are overwritten) |
| `agent.sock` | `0600` |
| `cloak export`, `cloak decrypt`, `cloak inject -o` output | `0600`, written atomically |

## Non-interactive use

`CLOAK_USERNAME` + `CLOAK_PASSWORD` (and `CLOAK_EXPORT_PASSWORD` for exports) let scripts and CI authenticate. Anything that can read those variables can read every secret, so never put them in a shell profile or a file an agent can read. Logins from environment variables are never cached in the agent.

## Recommendations

- Use a long, unique password from a password manager.
- Run `cloak lock` when you step away, or use `--ttl 5m`.
- Use `cloak run --mask` when sharing your screen or logs.
- Run `cloak scan --history` once per repository; rotate anything that was ever committed.
- Install the pre-commit hook: `cloak hook install`.
- Review `cloak audit` now and then.
