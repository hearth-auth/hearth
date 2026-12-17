#!/usr/bin/env bash
# scripts/check-test-quality.sh — CI guardrail for false-confidence test patterns.
#
# Tracks: HEA-571. Anti-pattern taxonomy: docs/dev/TESTING.md § "Test Quality
# Anti-Patterns".
#
# FAILS on:
#   A) assert!(<expr>.is_ok()) / .is_err()     in tests/, test-support/ and simulation/
#   E) A raw thread::sleep / time::sleep       in tests/, test-support/ and simulation/,
#      outside the polling helper test-support/src/poll.rs and outside the (file, function)
#      pairs listed in structure/test-sleeps.baseline. A baseline entry whose
#      function holds no raw sleep any more is stale, and fails: the list only
#      shrinks. Entry format, one per line: <path> <function> <reason>.
#   I) #[ignore = "..."] without an HEA-####   anywhere in tests/, test-support/,
#                                              simulation/, src/, or benches/
#   J) Runnable rustdoc fences in src/         (```rust / ```no_run / ```ignore
#                                              / ```should_panic / ```compile_fail)
#   K) Empty authz-field fixture — roles:, groups:, or org_groups: initialized
#      to Vec::new() or vec![] in tests/, test-support/ and simulation/. An empty-collection
#      fixture makes every round-trip assertion on those fields vacuous.
#      Root cause of incident C-1 (HEA-2150 / HEA-2158).
#
# WARNS (does not fail) on:
#   I) #[ignore] whose message contains "not yet implemented" — these tend to rot.
#
# A, E and K take no per-line exception (#1017): a comment is not structure.
#
# Scope note: src/ #[cfg(test)] inline modules are NOT yet scanned for A/E.
# They were outside the HEA-565 audit scope; broaden the lint after a follow-up
# audit, otherwise CI will fail on unaudited pre-existing patterns.
#
# Usage: scripts/check-test-quality.sh
# Exit:  0 if clean, 1 on any failure (warnings alone do not fail).

set -euo pipefail

# REPO_ROOT is overridable so scripts/tests/check-test-quality.test.sh can point
# the lint at a fixture tree. Unset (the CI and `make test-quality` case) it is
# this script's own repository, exactly as before.
REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$REPO_ROOT"

if [ -t 1 ]; then
  RED=$'\033[0;31m'; YEL=$'\033[0;33m'; GRN=$'\033[0;32m'
  BLD=$'\033[1m';    RST=$'\033[0m'
else
  RED=''; YEL=''; GRN=''; BLD=''; RST=''
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

VIOLATIONS=0
WARNINGS=0

# ---------------------------------------------------------------------------
# scan <label> <kind> <regex> <fix> <root> [root ...]
#
# Scans the given Rust source roots for <regex>; every match is a violation.
# ---------------------------------------------------------------------------
scan() {
  local label="$1" kind="$2" regex="$3" fix="$4"
  shift 4

  local roots=()
  local r
  for r in "$@"; do
    [ -d "$r" ] && roots+=("$r")
  done
  [ ${#roots[@]} -eq 0 ] && return 0

  local out="$TMP/violations.$kind"
  : > "$out"

  while IFS= read -r f; do
    awk -v regex="$regex" -v file="$f" '
      $0 ~ regex {
        line = $0
        sub(/^[ \t]+/, "", line)
        printf("%s:%d: %s\n", file, NR, line)
      }
    ' "$f" >> "$out"
  done < <(find "${roots[@]}" -type f -name '*.rs' 2>/dev/null | sort)

  if [ -s "$out" ]; then
    local count
    count=$(wc -l < "$out" | tr -d ' ')
    echo
    printf "%s%s✗ %s (%d):%s\n" "$RED" "$BLD" "$label" "$count" "$RST"
    sed 's/^/  /' "$out"
    printf "  %sfix:%s %s\n" "$YEL" "$RST" "$fix"
    VIOLATIONS=$((VIOLATIONS + count))
  fi
}

# ---------------------------------------------------------------------------
# Check A — Weak Result assertions in tests/ + test-support/ + simulation/.
#
#   assert!(<expr>.is_ok())  // does not verify the Ok value
#   assert!(<expr>.is_err()) // does not pin the Err variant
#
# Replace with `assert!(matches!(x, Err(SpecificError::Variant)))` or
# `let v = x.expect(...); assert_eq!(v.field, ...);`.
# Audit cleanup: HEA-567 (commits 2c6f565, 0f7eed0).
# ---------------------------------------------------------------------------
scan \
  "Weak Result assertions — use assert!(matches!(...)) to pin the variant" \
  "weak-assert" \
  'assert![(].*[.]is_(ok|err)[(][)]' \
  "pin the value or the variant: assert!(matches!(x, Err(E::Variant))) or x.expect(...)." \
  tests test-support simulation

# ---------------------------------------------------------------------------
# Check E — Raw wall-clock sleep in tests/ + test-support/ + simulation/.
#
# Wall-clock sleeps cause flaky CI and slow down the suite. A wait for a
# condition goes through test-support/src/poll.rs (eventually / throughout), the
# one place that sleeps. Event-based sync or tokio::time::advance need no
# sleep at all. A site code cannot fix yet is listed, with its reason, in
# structure/test-sleeps.baseline; the lint fails on an entry that matches no
# raw sleep, so the list only shrinks (#1017).
# Audit cleanup: HEA-569 (commit c8280dc).
# ---------------------------------------------------------------------------
SLEEP_HELPER="test-support/src/poll.rs"
SLEEP_BASELINE="structure/test-sleeps.baseline"
SLEEP_REGEX='(thread|time)::sleep(_until)?[(]'

sleep_roots=()
for r in tests test-support simulation; do
  [ -d "$r" ] && sleep_roots+=("$r")
done

sleep_sites="$TMP/sleep.sites"
: > "$sleep_sites"
if [ ${#sleep_roots[@]} -gt 0 ]; then
  while IFS= read -r f; do
    [ "$f" = "$SLEEP_HELPER" ] && continue
    awk -v regex="$SLEEP_REGEX" -v file="$f" '
      match($0, /^[[:space:]]*(pub(\([^)]*\))?[[:space:]]+)?((const|async|unsafe|extern)[[:space:]]+)*fn[[:space:]]+[A-Za-z_][A-Za-z0-9_]*/) {
        name = substr($0, RSTART, RLENGTH)
        sub(/.*fn[[:space:]]+/, "", name)
      }
      $0 ~ regex {
        line = $0
        sub(/^[ \t]+/, "", line)
        printf("%s\t%s\t%d\t%s\n", file, name, NR, line)
      }
    ' "$f"
  done < <(find "${sleep_roots[@]}" -type f -name '*.rs' 2>/dev/null | sort) >> "$sleep_sites"
fi

sleep_baseline="$TMP/sleep.baseline"
: > "$sleep_baseline"
[ -f "$SLEEP_BASELINE" ] && cp "$SLEEP_BASELINE" "$sleep_baseline"

sleep_out="$TMP/violations.sleep"
sleep_stale="$TMP/violations.sleep-baseline"
awk -F'\t' -v out="$sleep_out" -v stale="$sleep_stale" -v src="$SLEEP_BASELINE" '
  FILENAME == ARGV[1] {
    if ($0 ~ /^[[:space:]]*$/) next
    split($0, field, /[[:space:]]+/)
    if ($0 !~ /^[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]/) {
      printf("%s:%d: entry without a reason: %s\n", src, FNR, $0) > stale
      next
    }
    key = field[1] "\t" field[2]
    listed[key] = FNR
    next
  }
  {
    key = $1 "\t" $2
    if (key in listed) {
      used[key] = 1
    } else {
      printf("%s:%d: [%s] %s\n", $1, $3, $2, $4) > out
    }
  }
  END {
    for (key in listed) {
      if (!(key in used)) {
        split(key, k, "\t")
        printf("%s:%d: stale entry, no raw sleep left in %s %s: remove it\n", src, listed[key], k[1], k[2]) > stale
      }
    }
  }
' "$sleep_baseline" "$sleep_sites"
touch "$sleep_out" "$sleep_stale"

if [ -s "$sleep_out" ]; then
  count=$(wc -l < "$sleep_out" | tr -d ' ')
  echo
  printf "%s%s✗ Raw sleep — wait through test-support/src/poll.rs (%d):%s\n" \
    "$RED" "$BLD" "$count" "$RST"
  sed 's/^/  /' "$sleep_out"
  printf "  %sfix:%s wait for the condition with poll::eventually (or poll::throughout for a\n" \
    "$YEL" "$RST"
  printf "       window that must hold), wait on an event, or use tokio::time::advance.\n"
  VIOLATIONS=$((VIOLATIONS + count))
fi

if [ -s "$sleep_stale" ]; then
  count=$(wc -l < "$sleep_stale" | tr -d ' ')
  echo
  printf "%s%s✗ %s (%d):%s\n" "$RED" "$BLD" "$SLEEP_BASELINE" "$count" "$RST"
  sort "$sleep_stale" | sed 's/^/  /'
  printf "  %sfix:%s each entry is <path> <function> <reason>, for a raw sleep that is still there.\n" \
    "$YEL" "$RST"
  VIOLATIONS=$((VIOLATIONS + count))
fi

# ---------------------------------------------------------------------------
# Check K — Empty authz-field fixture in tests/ + test-support/ + simulation/.
#
# A struct literal where roles:, groups:, or org_groups: is initialized to
# Vec::new() or vec![] makes every round-trip assertion on those fields
# vacuous: vec![] == vec![] regardless of whether the implementation under
# test discards, truncates, or preserves the field.
#
# This was the direct cause of incident C-1 (HEA-2150): the backup round-trip
# test used empty roles/groups/org_groups fixtures, so the full test suite
# stayed green while the importer silently dropped all authz state on restore.
#
# Fix: populate the fixture with at least one non-empty value, also when the
# test does not exercise authz state: a non-empty value costs it nothing.
# Audit cleanup: HEA-2158.
# ---------------------------------------------------------------------------
scan \
  "Empty authz-field fixture — roles/groups/org_groups must be non-empty in round-trip tests (HEA-2158 / C-1)" \
  "empty-fixture" \
  '^[[:space:]]+(roles|groups|org_groups):[[:space:]]+(Vec::new[(][)]|vec![[][]])' \
  "populate the field with at least one value." \
  tests test-support simulation

# ---------------------------------------------------------------------------
# Check I — #[ignore] without a tracking reference (FAIL).
#                 stale "not yet implemented" reason (WARN).
#
# Ignored tests rot when nothing tracks why they're disabled. Every #[ignore]
# message must name the work that unblocks it: either an `HEA-####` issue or an
# OpenSpec task (`openspec:<change-id>#<task>`), which is how the remediation
# programme tracks its own backlog.
# Audit cleanup: HEA-568 (commit 69d9065).
#
# Two precision rules, both added under production-readiness task 24.4. A gate
# that cries wolf gets switched off, and a gate switched off is the fail-open
# this task exists to prevent:
#
#   * The match is anchored to the START of the trimmed line, so it fires on an
#     actual attribute and not on prose that merely mentions one. Before this,
#     a comment in src/rbac/resolution_cache.rs saying a test must NOT be
#     `#[ignore]`-d was itself reported as an untracked ignore.
#   * A line-continuation backslash means the attribute spans several source
#     lines; the tracking reference may appear on any of them, so the whole
#     attribute is joined before matching.
# ---------------------------------------------------------------------------
ignore_out="$TMP/ignore.violations"
ignore_warn_out="$TMP/ignore.warnings"
: > "$ignore_out"
: > "$ignore_warn_out"

ignore_roots=()
for r in tests test-support simulation src benches; do
  [ -d "$r" ] && ignore_roots+=("$r")
done

if [ ${#ignore_roots[@]} -gt 0 ]; then
  while IFS= read -r f; do
    awk -v file="$f" -v fail_out="$ignore_out" -v warn_out="$ignore_warn_out" '
      {
        line = $0
        sub(/^[ \t]+/, "", line)
      }
      line ~ /^#\[ignore/ {
        start = NR
        attr = line
        # A trailing backslash continues the attribute onto the next source
        # line; the tracking reference may live on any of them.
        while (attr ~ /\\[ \t]*$/ && (getline cont) > 0) {
          sub(/^[ \t]+/, "", cont)
          attr = attr " " cont
        }
        if (attr !~ /(HEA-[0-9]+|openspec:[A-Za-z0-9._-]+#[0-9]+(\.[0-9]+)*)/) {
          print file ":" start ": " line >> fail_out
        }
        if (tolower(attr) ~ /not yet implemented/) {
          print file ":" start ": " line >> warn_out
        }
      }
    ' "$f"
  done < <(find "${ignore_roots[@]}" -type f -name '*.rs' 2>/dev/null | sort)
fi

if [ -s "$ignore_out" ]; then
  count=$(wc -l < "$ignore_out" | tr -d ' ')
  echo
  printf "%s%s✗ #[ignore] without a tracking reference (%d):%s\n" \
    "$RED" "$BLD" "$count" "$RST"
  sed 's/^/  /' "$ignore_out"
  printf "  %sfix:%s name the work that unblocks it in the ignore message:\n" "$YEL" "$RST"
  printf "        %s#[ignore = \"HEA-1234: <why this test is disabled>\"]%s\n" "$BLD" "$RST"
  printf "        %s#[ignore = \"openspec:my-change#3.4: <why this test is disabled>\"]%s\n" \
    "$BLD" "$RST"
  VIOLATIONS=$((VIOLATIONS + count))
fi

if [ -s "$ignore_warn_out" ]; then
  count=$(wc -l < "$ignore_warn_out" | tr -d ' ')
  echo
  printf "%s%s⚠ stale #[ignore] reason — \"not yet implemented\" (%d):%s\n" \
    "$YEL" "$BLD" "$count" "$RST"
  sed 's/^/  /' "$ignore_warn_out"
  printf "  %sfix:%s update the message with the current blocker, or enable the test.\n" "$YEL" "$RST"
  WARNINGS=$((WARNINGS + count))
fi

# ---------------------------------------------------------------------------
# Check J — Runnable rustdoc fences in src/ (project rule: no doctests, ever).
#
# CLAUDE.md: "No doctests — ever. No /// ```rust fenced blocks in doc comments."
# This guards against the metrics.rs-style regression where a doctest is added
# inside //! / /// and silently runs in `cargo test --doc`. Allowed language
# tags for documentation blocks: text, json, toml, yaml, bash, sh, ignore-text.
# Audit cleanup: HEA-565 follow-up.
# ---------------------------------------------------------------------------
doctest_out="$TMP/doctest.violations"
: > "$doctest_out"
if [ -d src ]; then
  while IFS= read -r f; do
    awk -v file="$f" '
      /^[[:space:]]*\/\/[!\/].*```(rust|no_run|ignore|should_panic|compile_fail|edition[0-9]+)\b/ {
        line = $0; sub(/^[ \t]+/, "", line)
        printf("%s:%d: %s\n", file, NR, line)
      }
    ' "$f"
  done < <(find src -type f -name '*.rs' 2>/dev/null | sort) >> "$doctest_out"
fi
if [ -s "$doctest_out" ]; then
  count=$(wc -l < "$doctest_out" | tr -d ' ')
  echo
  printf "%s%s✗ Runnable rustdoc fence — doctests are banned by CLAUDE.md (%d):%s\n" \
    "$RED" "$BLD" "$count" "$RST"
  sed 's/^/  /' "$doctest_out"
  printf "  %sfix:%s use a non-runnable language tag (e.g. \`\`\`text) or move the example to a #[cfg(test)] mod or examples/.\n" "$YEL" "$RST"
  VIOLATIONS=$((VIOLATIONS + count))
fi

# ---------------------------------------------------------------------------
# Final tally.
# ---------------------------------------------------------------------------
echo
if [ "$VIOLATIONS" -eq 0 ]; then
  printf "%s✓ test-quality lint: 0 violations" "$GRN"
  [ "$WARNINGS" -gt 0 ] && printf ", %d warning(s)" "$WARNINGS"
  printf "%s\n" "$RST"
  exit 0
else
  printf "%s%s✗ test-quality lint: %d violation(s)" "$RED" "$BLD" "$VIOLATIONS"
  [ "$WARNINGS" -gt 0 ] && printf ", %d warning(s)" "$WARNINGS"
  printf "%s\n" "$RST"
  printf "  See docs/dev/TESTING.md § \"Test Quality Anti-Patterns\" for context.\n"
  exit 1
fi
