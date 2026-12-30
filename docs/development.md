# Development, Testing and Releasing

## Prerequisites

- Go 1.26+ (`go version`)
- git

## Build and run

```bash
go build -o cloak .        # build ./cloak
./cloak --help
go run . status            # run without building
```

## Use a sandbox vault

Point `CLOAK_HOME` at a throwaway directory so you never touch your real vault while developing:

```bash
export CLOAK_HOME="$(mktemp -d)/cloak-home"
./cloak setup
```

Unset it (or open a new terminal) to go back to your real vault.

## Tests

```bash
go test -race ./...        # unit tests (what CI runs)
gofmt -l .                 # should print nothing
go vet ./...
./scripts/smoke.sh         # end-to-end flows against a temporary vault
KEEP=1 ./scripts/smoke.sh  # ...and keep the sandbox to poke at
```

`scripts/smoke.sh` builds the binary and checks setup, init, import (managed comment and declarations), declared-only run, globals/other-environment/optional secrets, check, mask, set/get/unset, export, export-secure/decrypt/import-secure, inject, wrong passwords, roles, revoke, scan, the pre-commit hook and migrating a v0.1 project (including a cross-project reference becoming a linked value). The `manage` TUI (`@@` links, use global or custom) needs a real terminal; try it by hand. It uses `CLOAK_USERNAME`/`CLOAK_PASSWORD`, so it never prompts.

## Try it by hand

```bash
export CLOAK_HOME="$(mktemp -d)/cloak-home"
go build -o /tmp/cloak . && alias cloak=/tmp/cloak

cloak setup                                   # pick a username and password
mkdir -p /tmp/demo && cd /tmp/demo
printf 'API_KEY=sk_test_123\nDATABASE_URL=postgres://u:p@localhost/db\n' > .env
cloak init
cloak import .env && cat .env .cloak.yaml     # pick keys; they move to .cloak.yaml
cloak run -- sh -c 'echo $API_KEY'            # prompts once, then cached
cloak manage                                  # terminal UI
```

### The terminal-bound unlock

These checks need real terminals, so do them by hand (macOS or Linux):

1. **Terminal tab 1:** `cloak unlock`, then `cloak run -- env | grep API_KEY`. It doesn't prompt again.
2. **Terminal tab 2** (same `CLOAK_HOME`): `cloak status` shows locked in this terminal and one other terminal unlocked. `cloak list` asks for the password.
3. **No terminal** (like an AI agent): `cloak list </dev/null` fails with "no terminal to ask for a password", even while tab 1 is unlocked.
4. `cloak lock --all` clears every terminal. The agent's log is `$CLOAK_HOME/agent.log`.

## Continuous integration

`.github/workflows/build.yml` runs on pushes and PRs to `main` and `develop`:

| Job | What it does |
| --- | --- |
| Test | `go test -race` with coverage |
| Build | Cross-compiles linux/darwin (amd64, arm64) and windows/amd64 |
| Lint | `gofmt` and `go vet` |
| Vulnerability check | `govulncheck` |

Run the same build locally:

```bash
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  GOOS=${t%/*} GOARCH=${t#*/} go build -ldflags="-s -w" -o "dist/cloak-${t%/*}-${t#*/}" . && echo "built $t"
done
```

## Releasing

Pushing a tag that starts with `v` runs `.github/workflows/release.yml`. It:

1. Runs the tests.
2. Takes the version's section of `CHANGELOG.md` as the release notes.
3. Runs GoReleaser (`.goreleaser.yaml`), which builds the binaries with `cmd.Version` set to the tag, writes `checksums.txt`, publishes the GitHub release, updates Homebrew and Scoop, and puts the winget manifests on our fork of winget-pkgs. A package manager is skipped when its secret (`PACKAGE_REPOS_TOKEN`, `WINGET_TOKEN`) isn't set.
4. Signs build provenance (`gh attestation verify ...`).
5. Opens the pull request to winget. Microsoft allows 16 open ones per person, so it can be refused: the release is still fine, and the run shows a warning. When there is room, run the workflow by hand with the tag to offer it again.

Steps:

```bash
# 1. Update CHANGELOG.md: rename "Unreleased" to the version, and commit
# 2. Make sure main is green in Actions
git tag -a v0.1.0 -m "v0.1.0"
git push origin v0.1.0
```

Then watch the Release workflow in the repository's Actions tab.

### The curl installer

`install.sh` downloads the latest release's binary for your OS and CPU, verifies it against `checksums.txt` and installs it to `/usr/local/bin` (override with `INSTALL_DIR`):

```bash
curl -sSL https://raw.githubusercontent.com/MayR-Labs/cloak-go/main/install.sh | bash
curl -sSL https://raw.githubusercontent.com/MayR-Labs/cloak-go/main/install.sh | INSTALL_DIR="$HOME/.local/bin" bash
```

It only works once the repository is **public** and has **at least one published release**: it reads `releases/latest` from the GitHub API and downloads from the release assets. To test it before announcing a release, run it from your checkout after the first tag is published:

```bash
INSTALL_DIR="$(mktemp -d)" bash install.sh
```
