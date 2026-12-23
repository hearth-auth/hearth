#!/usr/bin/env bash
# scripts/proto-orphan-check.sh — fail if a generated SDK package directory has
# no matching .proto source.
#
# `buf generate` does not clean its output directory, and `proto-check` only
# runs `git diff` after generating. So a generated package whose .proto was
# deleted lingers in git and ships in the SDK: nothing regenerates it, nothing
# changes, and the diff never sees it. The authz package (the removed Zanzibar
# model) got into the published Go module exactly this way.
#
# This check compares the generated hearth/<pkg> directories against
# proto/hearth/<pkg>. A generated directory with no proto source is an orphan.
#
# Usage: scripts/proto-orphan-check.sh [REPO_ROOT]   (default: current dir)

set -uo pipefail

ROOT="${1:-.}"
proto_dir="$ROOT/proto/hearth"
status=0

for gen in \
    "$ROOT/sdks/typescript/src/generated/hearth" \
    "$ROOT/sdks/go/generated/hearth"
do
    [[ -d "$gen" ]] || continue
    for pkg in "$gen"/*/; do
        [[ -d "$pkg" ]] || continue
        name="$(basename "$pkg")"
        if [[ ! -d "$proto_dir/$name" ]]; then
            echo "::error::${pkg%/} has no ${proto_dir}/${name} — orphan of a deleted .proto. Delete the generated directory."
            status=1
        fi
    done
done

[[ "$status" -eq 0 ]] && echo "No orphaned generated packages."
exit "$status"
