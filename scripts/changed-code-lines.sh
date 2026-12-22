#!/usr/bin/env bash
# Prints how many lines of new production Rust code a change adds (#1017).
# The rules review (.github/workflows/rules-review.yml) runs when it is not 0.
#
# Usage: bash scripts/changed-code-lines.sh <base> [<head>]
#        bash scripts/changed-code-lines.sh - < a.diff
#
# Counted: the lines that the change adds in src/, or, when it adds none, the
# lines that it deletes. Not counted: tests, Kani proofs, generated code,
# whitespace, comments, imports, attributes other than derive, and a line that
# the change moves from another place in src/, also when its visibility changes.

set -euo pipefail

base="${1:?usage: changed-code-lines.sh <base> [<head>]}"
head="${2:-HEAD}"

source_diff() {
  if [ "$base" = - ]; then
    cat
    return
  fi
  git diff -M -w -U0 --no-color --no-ext-diff "$(git merge-base "$base" "$head")" "$head" -- \
    'src/*.rs' \
    ':!src/protocol/generated' \
    ':!src/**/tests.rs' ':!src/**/tests/**' \
    ':!src/**/proofs.rs' ':!src/**/kani_support.rs'
}

source_diff |
  awk '
    function code(line) {
      gsub(/^[ \t]+|[ \t]+$/, "", line)
      sub(/^pub(\([a-z: ]+\))? /, "", line)
      if (line ~ /^\/\//) return ""
      if (line ~ /^(use|mod|impl|extern crate) ?/ && line !~ /=/) return ""
      if (line ~ /^#!?\[/ && line !~ /derive/) return ""
      if (line ~ /^[A-Za-z0-9_:, {}*;()]*$/ && line !~ /[(].*[)]/ && line !~ /^(return|break|continue|let|if|else|match|loop)/) return ""
      return line
    }
    /^diff --git/ { in_hunk = 0; next }
    /^@@/ { in_hunk = 1; next }
    !in_hunk { next }
    /^\+/ { text = code(substr($0, 2)); if (text != "") added[text]++ }
    /^-/  { text = code(substr($0, 2)); if (text != "") gone[text]++ }
    END {
      for (text in added) if (added[text] > gone[text]) new += added[text] - gone[text]
      for (text in gone) if (gone[text] > added[text]) lost += gone[text] - added[text]
      print (new > 0 ? new : lost) + 0
    }'
