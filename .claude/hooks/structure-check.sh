#!/usr/bin/env bash

# PostToolUse hook: runs the structure checks (#1017) after an edit, in the
# worktree that holds the edited file. Exit code 2 shows stderr to the agent.

set -uo pipefail

file=$(jq -r '.tool_input.file_path // empty' 2>/dev/null) || exit 0
case "$file" in
  *.rs | */structure/* | */Cargo.toml | */clippy.toml | */deny.toml | */Makefile) ;;
  *) exit 0 ;;
esac

root=$(git -C "$(dirname "$file")" rev-parse --show-toplevel 2>/dev/null) || exit 0
[ -d "$root/xtask" ] || exit 0
cd "$root" || exit 0

# A separate, optimised build: it never waits for the lock of a running cargo
# build, and it keeps the checks under two seconds.
export CARGO_TARGET_DIR="$root/target/structure-check"
export CARGO_PROFILE_DEV_OPT_LEVEL=2 CARGO_PROFILE_DEV_DEBUG=none CARGO_INCREMENTAL=0
cargo build -q -p xtask 2>/dev/null || exit 0
xtask="$CARGO_TARGET_DIR/debug/xtask"

checks=$(sed -n 's/.*xtask -- \([a-z-]*\) check || status=1.*/\1/p' Makefile)
if git rev-parse -q --verify origin/main >/dev/null; then
  checks="$checks weaker"
fi

# Each check writes its own report, and a check that passes leaves it empty.
report_of() { printf '%s/%s.report' "$CARGO_TARGET_DIR" "$1"; }

run() {
  local output
  if [ "$1" = weaker ]; then
    output=$("$xtask" weaker check origin/main 2>&1)
  else
    output=$("$xtask" "$1" check 2>&1)
  fi && output=""
  printf '%s' "$output" >"$(report_of "$1")"
}

for check in $checks; do
  run "$check" &
done
wait

failed=0
for check in $checks; do
  report=$(<"$(report_of "$check")")
  [ -z "$report" ] && continue
  [ "$failed" -eq 0 ] && printf 'Structure check failed after the edit of %s:\n' "$file" >&2
  printf '\n%s\n' "$report" >&2
  failed=1
done
[ "$failed" -eq 0 ] || exit 2
