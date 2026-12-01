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

cloak import .env >/dev/null 2>&1 || fail "import"
grep -q 'STRIPE_KEY="cloak://STRIPE_KEY"' .env || fail ".env not rewritten"
grep -q hunter22 .env && fail ".env still has plaintext"
pass "import rewrites .env with references"

out=$(cloak run -q -- sh -c 'echo "$DATABASE_URL|$STRIPE_KEY"')
[ "$out" = "postgres://u:hunter22@db/app|sk_test_123456" ] || fail "run injected: $out"
pass "run injects secrets"

out=$(cloak run -q --mask -- sh -c 'echo "$STRIPE_KEY"')
[ "$out" = "••••••" ] || fail "mask: $out"
pass "run --mask"

set +e; cloak run -q -- sh -c 'exit 7'; code=$?; set -e
[ "$code" = 7 ] || fail "exit code $code"
pass "run passes exit codes through"

printf 'from-stdin' | cloak set NEW_KEY >/dev/null 2>&1
[ "$(cloak get NEW_KEY)" = "from-stdin" ] || fail "set/get"
cloak unset NEW_KEY >/dev/null 2>&1
cloak get NEW_KEY >/dev/null 2>&1 && fail "unset"
pass "set / get / unset"

cloak export .env.local >/dev/null 2>&1 || fail "export"
grep -q 'STRIPE_KEY="sk_test_123456"' .env.local || fail "export content"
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

out=$(printf 'url: cloak://DATABASE_URL\n' | cloak inject)
[ "$out" = "url: postgres://u:hunter22@db/app" ] || fail "inject: $out"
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

echo
printf '\033[0;32mAll smoke tests passed.\033[0m\n'
