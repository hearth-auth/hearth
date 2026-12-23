#!/usr/bin/env bash
# scripts/tests/proto-orphan-check.test.sh — tests for scripts/proto-orphan-check.sh.
#
# The check is the deliverable for the orphaned-generated-package finding: a
# generated directory whose .proto was deleted lingers in git and ships in the
# SDK, and proto-check's git diff never notices. So the test must prove the
# check REFUSES that state, and passes a clean tree.
#
# Usage: bash scripts/tests/proto-orphan-check.test.sh

set -uo pipefail

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/proto-orphan-check.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

failures=0

# build_tree writes a repo-shaped fixture under $1 with the given generated
# package names ($2 onward), and one proto source package: rbac.
build_tree() {
    local root="$1"; shift
    mkdir -p "$root/proto/hearth/rbac/v1"
    : > "$root/proto/hearth/rbac/v1/rbac.proto"
    local pkg
    for pkg in "$@"; do
        mkdir -p "$root/sdks/go/generated/hearth/$pkg/v1"
        : > "$root/sdks/go/generated/hearth/$pkg/v1/x.pb.go"
    done
}

run_case() {
    local name="$1" want="$2" root="$3" expect="${4:-}"
    local out got=0
    out="$(bash "$SCRIPT" "$root" 2>&1)" || got=$?
    if [[ "$got" -ne "$want" ]]; then
        echo "FAIL: ${name}: exit ${got}, want ${want}"
        echo "  output: ${out}"
        failures=$((failures + 1))
        return
    fi
    if [[ -n "$expect" && "$out" != *"$expect"* ]]; then
        echo "FAIL: ${name}: output did not mention '${expect}'"
        echo "  output: ${out}"
        failures=$((failures + 1))
        return
    fi
    echo "ok: ${name}"
}

clean="$TMP/clean"
build_tree "$clean" rbac
run_case "a generated package with a proto source passes" 0 "$clean"

orphan="$TMP/orphan"
build_tree "$orphan" rbac authz
run_case "a generated package with no proto source is refused" 1 "$orphan" "authz"

if [[ "$failures" -gt 0 ]]; then
    echo "${failures} test(s) failed."
    exit 1
fi
echo "All proto-orphan-check tests passed."
