#!/usr/bin/env bash
# The membership change of the learner round (cluster-learner.sh, task 4.4), run
# on a follower voter: adds node <id> as a learner, promotes it, then waits
# <after> seconds while the samplers keep running. Each step's start and end go
# to <events> with this node's clock, as "<name> TAB <unix s> TAB <detail>"
# (learner_rss.py reads them): add_start, add_done (detail: the CLI's exit
# status), promote_start, promote_done (the same), end.
#
# Usage: learner-change.sh <events> <id> <peer address> <promote wait> <after s>
# Environment: HEARTH_TOKEN_FILE (the system-realm token), HEARTH_URL
# (default https://127.0.0.1:8443), HEARTH_CA (default /opt/hearth/ca.crt),
# HEARTH (default /opt/hearth/hearth), ADD_WAIT (default 15m).
set -uo pipefail

events=${1:?usage: learner-change.sh <events> <id> <peer address> <promote wait> <after s>}
id=${2:?}
address=${3:?}
promote_wait=${4:?}
after=${5:?}
hearth=${HEARTH:-/opt/hearth/hearth}
url=${HEARTH_URL:-https://127.0.0.1:8443}
ca=${HEARTH_CA:-/opt/hearth/ca.crt}
HEARTH_TOKEN=$(cat "${HEARTH_TOKEN_FILE:?}")
export HEARTH_TOKEN

event() { printf '%s\t%s\t%s\n' "$1" "$(date +%s.%N)" "${2:-}" >> "$events"; }
members() { "$hearth" cluster members "$@" --url "$url" --token-env HEARTH_TOKEN --ca-cert "$ca"; }

event add_start
members add --node-id "$id" --address "$address" --add-wait "${ADD_WAIT:-15m}"
rc=$?
event add_done "$rc"
if [ "$rc" = 0 ]; then
  event promote_start
  members promote --node-id "$id" --wait "$promote_wait"
  rc=$?
  event promote_done "$rc"
fi
[ "$rc" = 0 ] && sleep "$after"
event end
