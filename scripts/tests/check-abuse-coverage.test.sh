#!/usr/bin/env bash
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK="${SCRIPT_DIR}/check-abuse-coverage.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

failures=0

run_case() {
  local name=$1 want=$2 body=$3
  local dir="$TMP/$name"
  mkdir -p "$dir"
  printf '### Requirement: A-7 example guard\n' > "$dir/spec.md"
  printf '%s\n' "$body" > "$dir/abuse_case.rs"
  SPEC_DOC="$dir/spec.md" TEST_GLOB="$dir/abuse_*.rs" bash "$CHECK" >/dev/null 2>&1
  local got=$?
  if { [ "$want" = pass ] && [ "$got" -eq 0 ]; } || { [ "$want" = fail ] && [ "$got" -ne 0 ]; }; then
    echo "ok   $name"
  else
    echo "FAIL $name: want $want, exit $got"
    failures=$((failures + 1))
  fi
}

run_case test_name_carries_the_id pass '#[test]
fn a7_rejects_the_attack() {}'
run_case async_test_name_carries_the_id pass '#[tokio::test]
async fn a7_rejects_the_attack() {}'
run_case id_only_in_a_comment fail '// A-7: rejects the attack
#[test]
fn rejects_the_attack() {}'
run_case id_only_in_a_string fail '#[test]
fn rejects_the_attack() { let _ = "A-7"; }'
run_case longer_id_does_not_cover_a_shorter_one fail '#[test]
fn a70_rejects_the_attack() {}'
run_case id_in_the_middle_of_a_name fail '#[test]
fn rejects_a7_attack() {}'

if [ "$failures" -ne 0 ]; then
  echo "$failures case(s) failed"
  exit 1
fi
echo "all cases passed"
