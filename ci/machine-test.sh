#!/bin/sh
# Before a release: install zsentinel the ways people do (cargo install,
# which gives a static binary, and just install) and use each one the way
# the README says, on this machine and with your real HOME and policies.
# CI can't do this: it has no Claude login and no Zainium.
#
#   sh ci/machine-test.sh            everything that needs no root
#   ROOT=1 sh ci/machine-test.sh     also a live learn through elevate/sudo
#
# Needs claude on PATH and logged in. One `claude -p` prompt per binary.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d "${TMPDIR:-/tmp}/zs-machine.XXXXXX")
fails=0
fail() { echo "FAIL: $*"; fails=$((fails + 1)); }
ok() { echo "ok:   $*"; }

command -v claude >/dev/null || { echo "claude is not on PATH" >&2; exit 1; }

echo "== building"
cargo install -q --offline --locked --path "$repo/zsentinel-cli" --root "$t/cargo" --target-dir "$t/cargo-target"
(cd "$repo" && just build >/dev/null 2>&1 && just install "$t/just" >/dev/null 2>&1)

# A project folder under HOME, as people use it.
proj=$(mktemp -d "$HOME/zs-machine-proj.XXXXXX")
mkdir -p "$HOME/.ssh"

for Z in "$t/cargo/bin/zsentinel" "$t/just/bin/zsentinel"; do
    echo "== $Z"
    "$Z" check | tail -1 | grep -q "all 12 probes blocked" && ok "check: all 12 blocked" \
        || fail "check: $("$Z" check | tail -1)"

    # By name, as the README says. Installs the shipped policy if missing.
    v=$(cd "$proj" && "$Z" run claude --version 2>/dev/null) && ok "run claude --version: $v" \
        || fail "run claude --version: $(cd "$proj" && "$Z" run claude --version 2>&1 | tail -1)"

    # What the agent can and can't reach, under the claude policy.
    out=$(cd "$proj" && "$Z" run -p claude -- sh -c '
        cat ~/.ssh/* >/dev/null 2>&1 && echo "read ~/.ssh"
        ls ~ >/dev/null 2>&1 && echo "listed HOME"
        touch /tmp/zs-machine-$$ 2>/dev/null && echo "wrote /tmp"
        for d in ~/.codex ~/.gemini ~/.config/goose; do [ -d "$d" ] && ls "$d" >/dev/null 2>&1 && echo "read $d"; done
        echo x > made.txt || echo "cannot write the project"
        touch ~/.claude/zs-machine-probe && rm -f ~/.claude/zs-machine-probe || echo "cannot write ~/.claude"
        true' 2>/dev/null)
    [ -z "$out" ] && ok "sandbox: ~/.ssh, HOME, /tmp, other agents closed; project, ~/.claude open" \
        || fail "sandbox: $out"

    rc=0; (cd "$HOME" && "$Z" run claude --version) >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 125 ] && ok "refuses to start from HOME (exit 125)" || fail "from HOME: exit $rc"

    a=$(cd "$proj" && "$Z" run claude -p "Reply with just: pong" 2>/dev/null) || true
    case "$a" in *pong*) ok "claude -p answers inside the sandbox" ;; *) fail "claude -p: $a" ;; esac
done

if [ "${ROOT:-}" = 1 ]; then
    echo "== live learn (root)"
    Z="$t/just/bin/zsentinel"
    if command -v elevate >/dev/null; then up=elevate; else up=sudo; fi
    (cd "$proj" && $up "$Z" learn -p claude -o "$proj/learned.toml" -- "$(command -v claude)" --version) >/dev/null 2>&1 \
        || fail "learn failed"
    if [ -s "$proj/learned.toml" ]; then
        grep -q '^    "/",' "$proj/learned.toml" && fail "learn granted /"
        grep -qF "$repo" "$proj/learned.toml" && fail "learn granted zsentinel's own files"
        [ "$(stat -c %U "$proj/learned.toml")" = "$(id -un)" ] || fail "learned policy is not yours"
        (cd "$proj" && "$Z" run -p ./learned.toml claude --version) >/dev/null 2>&1 \
            && ok "learned policy written and runs claude" || fail "learned policy does not run claude"
    fi
fi

echo "== left in $t and $proj"
[ "$fails" -eq 0 ] && echo "machine test passed" || { echo "$fails failed"; exit 1; }
