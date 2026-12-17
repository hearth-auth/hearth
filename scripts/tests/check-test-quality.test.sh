#!/usr/bin/env bash
# scripts/tests/check-test-quality.test.sh — tests for scripts/check-test-quality.sh:
# check I (#[ignore] must name its tracking work), and checks A, E and K, which
# take no per-line exception (#1017).
#
# Added under production-readiness task 24.4. `make test-quality` is a merge
# gate: Makefile's `check` target runs it, and ci.yml's `quality` job — which
# is in `required-summary`'s `needs:` — runs it as its own step. It was RED at
# HEAD on two findings, one of them a false positive: the rule grepped for the
# literal text `#[ignore` anywhere on a line, so a prose comment in
# src/rbac/resolution_cache.rs saying a test must NOT be `#[ignore]`-d reported
# itself as an untracked ignore. A gate that cries wolf gets switched off, and a
# gate switched off is a fail-open merge gate.
#
#   case 1   an untracked #[ignore] is still rejected (the rule's whole point)
#   case 2   an HEA-#### reference is accepted
#   case 3   an openspec:<change>#<task> reference is accepted
#   case 4   prose that merely mentions #[ignore] is NOT a violation
#   case 5   a continuation line carrying the reference is accepted
#   case 6   a raw sleep is rejected, AUDIT comment or not
#   case 7   a weak Result assertion is rejected, AUDIT comment or not
#   case 8   an empty authz fixture is rejected, AUDIT comment or not
#   case 9   a raw sleep inside the polling helper (test-support/src/poll.rs) is accepted
#   case 10  a raw sleep in a baselined (file, function) is accepted
#   case 11  a baselined function does not cover another function of its file
#   case 12  a baseline entry whose function holds no raw sleep is rejected as stale
#   case 13  a baseline entry without a reason is rejected
#
# Usage: bash scripts/tests/check-test-quality.test.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK="${SCRIPT_DIR}/check-test-quality.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

failures=0
case_n=0

# run_case <name> <expected-exit> <fixture contents> [expected-substring] [baseline]
#
# The fixture is written to tests/fixture.rs, or to $FIXTURE when it is set.
# A non-empty [baseline] is written to structure/test-sleeps.baseline.
run_case() {
    local name="$1" want="$2" body="$3" expect="${4:-}" baseline="${5:-}"
    local fixture="${FIXTURE:-tests/fixture.rs}"
    case_n=$((case_n + 1))
    local dir="${TMP}/case-${case_n}"
    mkdir -p "$(dirname "${dir}/${fixture}")"
    printf '%s' "$body" > "${dir}/${fixture}"
    if [[ -n "$baseline" ]]; then
        mkdir -p "${dir}/structure"
        printf '%s' "$baseline" > "${dir}/structure/test-sleeps.baseline"
    fi

    local out got=0
    out="$(REPO_ROOT="$dir" bash "$CHECK" 2>&1)" || got=$?
    if [[ "$got" -ne "$want" ]]; then
        echo "FAIL: ${name} — expected exit ${want}, got ${got}"
        sed 's/^/    /' <<<"$out"
        failures=$((failures + 1))
        return
    fi
    if [[ -n "$expect" && "$out" != *"$expect"* ]]; then
        echo "FAIL: ${name} — output missing expected text: ${expect}"
        sed 's/^/    /' <<<"$out"
        failures=$((failures + 1))
        return
    fi
    echo "ok: ${name}"
}

# 1 — the rule's whole point: an ignore that names no tracking work.
run_case "an untracked #[ignore] is rejected" 1 \
'#[ignore = "flaky on CI"]
#[test]
fn parked() {
    assert_eq!(1, 1);
}
' \
    "without a tracking reference"

# 2 — an HEA-#### reference is the long-standing convention.
run_case "an HEA-#### reference is accepted" 0 \
'#[ignore = "HEA-1114: blocked on the unified AbuseGuard facade"]
#[test]
fn parked() {
    assert_eq!(1, 1);
}
' ""

# 3 — the remediation programme tracks its backlog in OpenSpec, not in issues.
run_case "an openspec task reference is accepted" 0 \
'#[ignore = "openspec:production-readiness-remediation#21.11: acceptance criterion"]
#[test]
fn parked() {
    assert_eq!(1, 1);
}
' ""

# 4 — THE FALSE POSITIVE (src/rbac/resolution_cache.rs:427). Prose about the
#     attribute is not the attribute.
run_case "prose mentioning #[ignore] is not a violation" 0 \
'#[test]
fn loaded() {
    // This must NOT be "fixed" by lowering the iteration count again or by
    // #[ignore]-ing this test: the same pattern is used on hot paths.
    assert_eq!(1, 1);
}
' ""

# 5 — a long reason wraps with a trailing backslash; the reference may sit on
#     any continuation line.
run_case "a reference on a continuation line is accepted" 0 \
'#[ignore = "byte-identity across pre-auth realm shapes is not implemented; \
            openspec:production-readiness-remediation#21.11 tracks it"]
#[test]
fn parked() {
    assert_eq!(1, 1);
}
' ""

# 6 — #1017: a comment is not structure. The AUDIT marker no longer excuses
#     a sleep; a wait goes through test-support/src/poll.rs.
run_case "a raw sleep with an AUDIT comment is rejected" 1 \
'#[tokio::test]
async fn waits() {
    // AUDIT: justified-sleep: poll interval
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
}
' \
    "tests/fixture.rs:4: [waits]"

# 7 — the marker is gone from check A too.
run_case "a weak assert with an AUDIT comment is rejected" 1 \
'#[test]
fn weak() {
    assert!(parse().is_ok()); // AUDIT: justified-weak-assert: any Ok will do
}
' \
    "Weak Result assertions"

# 8 — and from check K.
run_case "an empty authz fixture with an AUDIT comment is rejected" 1 \
'fn fixture() -> Claims {
    Claims {
        // AUDIT: justified-empty-fixture: signing only
        roles: Vec::new(),
    }
}
' \
    "Empty authz-field fixture"

# 9 — the polling helper owns the one raw sleep.
FIXTURE=test-support/src/poll.rs run_case "a raw sleep inside the polling helper is accepted" 0 \
'pub fn eventually() {
    std::thread::sleep(std::time::Duration::from_millis(5));
}
' ""

# 10 — a site code cannot fix yet is named, with its reason, in the baseline.
run_case "a baselined sleep is accepted" 0 \
'#[test]
fn measures_a_window() {
    std::thread::sleep(std::time::Duration::from_millis(500));
}
' "" \
'tests/fixture.rs measures_a_window the window is the measurement
'

# 11 — the key is the (file, function) pair, not the file.
run_case "a baselined function does not cover its neighbour" 1 \
'#[test]
fn measures_a_window() {
    std::thread::sleep(std::time::Duration::from_millis(500));
}

#[test]
fn settles() {
    std::thread::sleep(std::time::Duration::from_millis(100));
}
' \
    "tests/fixture.rs:8: [settles]" \
'tests/fixture.rs measures_a_window the window is the measurement
'

# 12 — the baseline only shrinks: an entry with no sleep left is stale.
run_case "a stale baseline entry is rejected" 1 \
'#[test]
fn measures_a_window() {
    assert_eq!(1, 1);
}
' \
    "stale" \
'tests/fixture.rs measures_a_window the window is the measurement
'

# 13 — an entry names why code cannot fix the site.
run_case "a baseline entry without a reason is rejected" 1 \
'#[test]
fn measures_a_window() {
    std::thread::sleep(std::time::Duration::from_millis(500));
}
' \
    "without a reason" \
'tests/fixture.rs measures_a_window
'

echo ""
if [[ $failures -gt 0 ]]; then
    echo "✗ check-test-quality self-test: ${failures} case(s) failed"
    exit 1
fi
echo "✓ check-test-quality self-test: ${case_n} cases passed"
exit 0
