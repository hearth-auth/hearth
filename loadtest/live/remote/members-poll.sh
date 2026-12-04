#!/usr/bin/env bash
# Polls GET /admin/cluster/members once a second (cluster-learner.sh, task 4.4)
# and appends one JSON line per poll to <out>:
#   {"ts": <unix s>, "ok": true, "members": <the answer>}
#   {"ts": <unix s>, "ok": false, "error": "<why>"}
# Run it on a follower: the follower forwards the call to the leader, so the
# lag and matched index are the leader's, and the leader serves no HTTP for it.
#
# Usage: members-poll.sh <out> <base url> <token file> <ca cert>
# The token file holds a system-realm token (hearth admin token); it is read on
# each poll and never printed. Runs until it is stopped.
set -uo pipefail

out=${1:?usage: members-poll.sh <out> <base url> <token file> <ca cert>}
url=${2:?}
token_file=${3:?}
ca=${4:?}
system_realm=00000000-0000-0000-0000-000000000000
body=$(mktemp)
trap 'rm -f "$body"' EXIT

while :; do
  t0=$(date +%s.%N)
  code=$(curl -s -o "$body" -w '%{http_code}' --max-time 2 --cacert "$ca" \
    -H "Authorization: Bearer $(cat "$token_file")" -H "X-Realm-ID: $system_realm" \
    "$url/admin/cluster/members" 2> /dev/null)
  if [ "$code" = 200 ] && [ -s "$body" ]; then
    printf '{"ts": %s, "ok": true, "members": %s}\n' "$t0" "$(tr -d '\n' < "$body")" >> "$out"
  else
    printf '{"ts": %s, "ok": false, "error": "http %s"}\n' "$t0" "${code:-none}" >> "$out"
  fi
  # The next poll one second after this one started.
  sleep "$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN { d = 1 - (b - a); print (d > 0 ? d : 0) }')"
done
