#!/usr/bin/env bash
# Tests for scripts/check-auth-discard.sh (#1017: no escape hatch).
#
# Usage: bash scripts/tests/check-auth-discard.test.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK="${SCRIPT_DIR}/check-auth-discard.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

failures=0
case_n=0

run_case() {
    local name="$1" want="$2" body="$3"
    case_n=$((case_n + 1))
    local dir="${TMP}/case-${case_n}"
    mkdir -p "${dir}/src/protocol/http"
    printf '%s\n' "$body" > "${dir}/src/protocol/http/admin.rs"
    git -C "$dir" init -q
    local got
    (cd "$dir" && bash "$CHECK" >/dev/null 2>&1)
    got=$?
    if [[ "$got" == "$want" ]]; then
        echo "ok   ${case_n} ${name}"
    else
        echo "FAIL ${case_n} ${name}: exit ${got}, want ${want}"
        failures=$((failures + 1))
    fi
}

run_case "bound call passes" 0 \
    '    let auth = extract_admin_auth(&headers, &state)?;'
run_case "let _ = discard fails" 1 \
    '    let _ = extract_admin_auth(&headers, &state);'
run_case "let _auth discard fails" 1 \
    '    let _auth = authenticate_admin(&headers, &state);'
run_case "unbound call fails" 1 \
    '    extract_admin_auth(&headers, &state);'
run_case "a marker comment does not hide a discard" 1 \
    '    let _ = extract_admin_auth(&headers, &state); // auth-discard-lint-allow'
run_case "a marker comment does not hide an unbound call" 1 \
    '    extract_admin_auth(&headers, &state); // auth-discard-lint-allow'

if (( failures > 0 )); then
    echo "check-auth-discard.test: ${failures} of ${case_n} case(s) failed"
    exit 1
fi
echo "check-auth-discard.test: ${case_n} case(s) passed"
