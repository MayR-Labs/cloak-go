#!/usr/bin/env bash
# End-to-end smoke test: builds cloak and runs the main flows against a
# throwaway vault (CLOAK_HOME in a temp dir). Your real vault is never touched.
#
# Usage: ./scripts/smoke.sh          (keep the sandbox with KEEP=1)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/cloak-smoke.XXXXXX")"
export CLOAK_HOME="$WORK/home"
export CLOAK_USERNAME=smoke CLOAK_PASSWORD=smoke-password-123 CLOAK_EXPORT_PASSWORD=export-password-123
BIN="$WORK/cloak"

cleanup() {
    "$BIN" agent stop >/dev/null 2>&1 || true
    if [ "${KEEP:-}" = "1" ]; then echo "Sandbox kept at $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

pass() { printf '\033[0;32m✓\033[0m %s\n' "$1"; }
fail() { printf '\033[0;31m✗ %s\033[0m\n' "$1"; exit 1; }

echo "Building..."
(cd "$ROOT" && go build -o "$BIN" .)
cloak() { "$BIN" "$@"; }

printf 'smoke\n%s\n%s\n' "$CLOAK_PASSWORD" "$CLOAK_PASSWORD" | cloak setup >/dev/null 2>&1 || fail "setup"
pass "setup"

mkdir -p "$WORK/app" && cd "$WORK/app"
git init -q
printf '# config\nAPP_NAME=demo\nDATABASE_URL=postgres://u:hunter22@db/app\nSTRIPE_KEY="sk_test_123456"\n' > .env
cloak init --name "Smoke App" >/dev/null 2>&1 || fail "init"
[ -f .cloak.yaml ] || fail ".cloak.yaml missing"
pass "init"

cloak import .env --keys DATABASE_URL,STRIPE_KEY >/dev/null 2>&1 || fail "import"
grep -q hunter22 .env && fail ".env still has plaintext"
grep -q '^APP_NAME=demo$' .env || fail "non-secret line was removed"
head -4 .env | tr '\n' '|' | grep -q '^# Cloak Managed Secrets|# The below keys are managed by cloak: see .cloak.yaml|# DATABASE_URL|# STRIPE_KEY|$' || fail "managed block: $(head -4 .env)"
grep -q '^  STRIPE_KEY:' .cloak.yaml || fail "STRIPE_KEY not declared"
pass "import removes secrets from .env, adds the managed comment and declares them"

out=$(cloak run -q -- sh -c 'echo "$DATABASE_URL|$STRIPE_KEY|${APP_NAME-unset}"')
[ "$out" = "postgres://u:hunter22@db/app|sk_test_123456|unset" ] || fail "run injected: $out"
pass "run injects declared secrets only"

cloak globals set GITHUB_TOKEN=ghp_global >/dev/null 2>&1 || fail "globals set"
[ "$(cloak globals get GITHUB_TOKEN)" = ghp_global ] || fail "globals get"
cloak set -e ci API_URL=https://ci.example --no-declare >/dev/null 2>&1
cloak declare GITHUB_TOKEN --from @global/GITHUB_TOKEN >/dev/null 2>&1 || fail "declare --from @global"
cloak declare CI_API --from @env:ci/API_URL >/dev/null 2>&1
cloak declare SENTRY_DSN --optional >/dev/null 2>&1
out=$(cloak run -q -- sh -c 'echo "$GITHUB_TOKEN|$CI_API|${SENTRY_DSN-unset}"')
[ "$out" = "ghp_global|https://ci.example|unset" ] || fail "global/other-env/optional: $out"
grep -q '^# GITHUB_TOKEN$' .env || fail "managed block not updated by declare"
cloak declare X --from @other-project/X >/dev/null 2>&1 && fail "project reference accepted"
pass "globals, other-environment and optional secrets; project references rejected"

cloak declare NEEDED >/dev/null 2>&1
cloak run -q -- true >/dev/null 2>&1 && fail "run started with a missing required secret"
cloak check >/dev/null 2>&1 && fail "check passed with a missing required secret"
cloak undeclare NEEDED >/dev/null 2>&1
cloak check >/dev/null 2>&1 || fail "check"
pass "missing required secrets stop run; cloak check"

out=$(cloak run -q --mask -- sh -c 'echo "$STRIPE_KEY"')
[ "$out" = "••••••" ] || fail "mask: $out"
pass "run --mask"

set +e; cloak run -q -- sh -c 'exit 7'; code=$?; set -e
[ "$code" = 7 ] || fail "exit code $code"
pass "run passes exit codes through"

printf 'from-stdin' | cloak set NEW_KEY >/dev/null 2>&1
[ "$(cloak get NEW_KEY)" = "from-stdin" ] || fail "set/get"
grep -q '^  NEW_KEY:' .cloak.yaml || fail "set did not declare"
cloak unset NEW_KEY >/dev/null 2>&1
cloak get NEW_KEY >/dev/null 2>&1 && fail "unset"
grep -q NEW_KEY .cloak.yaml .env && fail "unset did not undeclare"
pass "set / get / unset keep .cloak.yaml and .env in sync"

cloak export .env.local >/dev/null 2>&1 || fail "export"
grep -q 'STRIPE_KEY="sk_test_123456"' .env.local || fail "export content"
grep -q APP_NAME .env.local && fail "export included an undeclared value"
[ "$(stat -f %Lp .env.local 2>/dev/null || stat -c %a .env.local)" = 600 ] || fail "export permissions"
pass "export (0600)"

rm .env.local
cloak export-secure .env.local --hint smoke >/dev/null 2>&1 || fail "export-secure"
[ -f .env.local.encrypted ] && [ -f .env.local.meta ] || fail "export-secure files"
grep -q sk_test .env.local.meta && fail "meta leaks a value"
cloak decrypt .env.local >/dev/null 2>&1 || fail "decrypt"
grep -q sk_test_123456 .env.local || fail "decrypt content"
CLOAK_EXPORT_PASSWORD=wrong-password cloak decrypt .env.local -o - >/dev/null 2>&1 && fail "wrong export password accepted"
pass "export-secure / decrypt"

cloak import-secure .env.local -e staging >/dev/null 2>&1 || fail "import-secure"
[ "$(cloak get -e staging STRIPE_KEY)" = sk_test_123456 ] || fail "import-secure content"
pass "import-secure"

out=$(printf 'url: cloak://DATABASE_URL ci: cloak://@env:ci/API_URL gh: cloak://@global/GITHUB_TOKEN\n' | cloak inject)
[ "$out" = "url: postgres://u:hunter22@db/app ci: https://ci.example gh: ghp_global" ] || fail "inject: $out"
pass "inject"

CLOAK_PASSWORD=wrong-password cloak list >/dev/null 2>&1 && fail "wrong password accepted"
env -u CLOAK_USERNAME -u CLOAK_PASSWORD "$BIN" list </dev/null >/dev/null 2>&1 && fail "no-terminal process got secrets"
pass "wrong password and no-terminal processes are refused"

printf 'viewer-pass-123\nviewer-pass-123\n' | cloak user add viewer >/dev/null 2>&1 || fail "user add"
cloak access grant viewer >/dev/null 2>&1 || fail "grant"
[ "$(CLOAK_USERNAME=viewer CLOAK_PASSWORD=viewer-pass-123 cloak get STRIPE_KEY)" = sk_test_123456 ] || fail "viewer read"
CLOAK_USERNAME=viewer CLOAK_PASSWORD=viewer-pass-123 cloak set X=1 >/dev/null 2>&1 && fail "viewer could write"
cloak access revoke viewer >/dev/null 2>&1 || fail "revoke"
CLOAK_USERNAME=viewer CLOAK_PASSWORD=viewer-pass-123 cloak list >/dev/null 2>&1 && fail "revoked user still has access"
pass "roles, grant and revoke"

printf 'TOKEN=ghp_abcdefghijklmnopqrstuvwxyz123456\n' > .env.production
cloak scan --strict >/dev/null 2>&1 && fail "scan missed a token"
cloak hook install >/dev/null 2>&1
git add .env.production
git -c user.email=s@s -c user.name=s commit -qm test >/dev/null 2>&1 && fail "hook allowed a secret"
pass "scan and pre-commit hook"

cloak audit -n 5 >/dev/null 2>&1 || fail "audit"
pass "audit"

# v0.1 project: references in .env, no secrets section
mkdir -p "$WORK/old" && cd "$WORK/old"
cloak init --name old >/dev/null 2>&1
id=$(awk '/^project:/ {print $2}' .cloak.yaml)
printf 'project: %s\nname: old\n' "$id" > .cloak.yaml
cloak set -p "$id" A=1 B=2 >/dev/null 2>&1
printf 'PORT=3000\nA="cloak://A"\nRENAMED="cloak://B"\nFROM_APP="cloak://@smoke-app/STRIPE_KEY"\n' > .env
cloak run -q -- true >/dev/null 2>&1 && fail "v0.1 project ran without migrating"
cloak migrate --yes >/dev/null 2>&1 || fail "migrate"
grep -q 'cloak://' .env && fail "migrate left references in .env"
out=$(cloak run -q -- sh -c 'echo "$A|$RENAMED|$FROM_APP"')
[ "$out" = "1|2|sk_test_123456" ] || fail "after migrate: $out"
cloak list 2>/dev/null | grep -q 'FROM_APP.*→ Smoke App/dev/STRIPE_KEY' || fail "cross-project reference was not turned into a link"
cd "$WORK/app" && cloak set STRIPE_KEY=sk_test_rotated >/dev/null 2>&1 && cd "$WORK/old"
[ "$(cloak get FROM_APP)" = sk_test_rotated ] || fail "linked value did not follow its source"
pass "migrate a v0.1 project (cross-project references become links)"

echo
printf '\033[0;32mAll smoke tests passed.\033[0m\n'
