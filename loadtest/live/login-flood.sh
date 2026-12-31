#!/usr/bin/env bash
# Grades the two login-overload budgets (openspec performance-budgets) on one Linux
# host: login goodput past saturation, and the latency of refresh, introspect and
# userinfo during a login flood. It runs a production-mode Hearth server on one set
# of CPUs and k6 on another, finds each journey's sustained rate with a short ramp,
# runs stress.js's login-flood journey, and grades it with flood.py.
#
# It needs no root and no systemd, and port 8443 must be free. The other work on the
# host changes the numbers: compare two binaries on a quiet host only. A run with the
# defaults takes about 5 minutes.
#
# Usage: login-flood.sh <hearth binary> <out dir>
#
# To compare two binaries at the same offered rates, give the second run the
# sustained rates that the first one wrote:
#   login-flood.sh old/hearth out-old
#   env $(cat out-old/rates.env) login-flood.sh new/hearth out-new
#
# Environment (default):
#   K6                     the k6 binary (k6)
#   SERVER_CPUS, K6_CPUS   taskset CPU lists (0,1 and 2,3)
#   LOGIN_SUSTAINED, REFRESH_SUSTAINED, INTROSPECT_SUSTAINED, USERINFO_SUSTAINED
#                          journeys per second; a journey with a rate gets no ramp
#   LOGIN_RAMP, REFRESH_RAMP, INTROSPECT_RAMP, USERINFO_RAMP
#                          "<start> <step> <steps>" of each ramp, per second
#                          (25 5 8; 300 300 5; 500 750 5; 500 750 5)
#   RAMP_HOLD_S            measured seconds of each ramp step (6)
#   FLOOD_HOLD_S           measured seconds of each flood step (12)
#   SIDE_GROUPS            side journeys that run together (k6/schedule.js). The
#                          default runs them in turn; refresh+introspect+userinfo
#                          runs all three at once
#   VUS                    k6 VUs of each journey (64)
#   LOGIN_USERS            users with a password (500)
#
# The out dir, which must be new or empty, receives report.md, flood.json, rates.env,
# server.log, the sampler CSVs, and for each k6 run its raw CSV, summary and log.
# The exit status is flood.py's: 0 when both budgets are met, 1 when not,
# or 2 when the test could not run.
set -euo pipefail

usage="usage: login-flood.sh <hearth binary> <out dir>"
hearth=$(realpath "${1:?$usage}")
mkdir -p "${2:?$usage}"
out=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)

K6=${K6:-k6}
SERVER_CPUS=${SERVER_CPUS:-0,1}
K6_CPUS=${K6_CPUS:-2,3}
LOGIN_RAMP=${LOGIN_RAMP:-25 5 8}
REFRESH_RAMP=${REFRESH_RAMP:-300 300 5}
INTROSPECT_RAMP=${INTROSPECT_RAMP:-500 750 5}
USERINFO_RAMP=${USERINFO_RAMP:-500 750 5}
RAMP_HOLD_S=${RAMP_HOLD_S:-6}
FLOOD_HOLD_S=${FLOOD_HOLD_S:-12}
VUS=${VUS:-64}
LOGIN_USERS=${LOGIN_USERS:-500}
RAMP_S=2

# Everything is on this host: no request may go to a proxy.
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY

log() { printf 'login-flood: %s\n' "$*" >&2; }
die() {
  log "FAILED: $*"
  exit 2
}

[ -z "$(ls -A "$out")" ] || die "$out is not empty"
k6=$(realpath "$(command -v "$K6")") || die "no k6 binary: set K6"
! (exec 3<> /dev/tcp/127.0.0.1/8443) 2> /dev/null || die "port 8443 is in use"

work=$(mktemp -d)
pids=()
cleanup() {
  local pid
  for pid in "${pids[@]}"; do
    kill "$pid" 2> /dev/null || true
  done
  wait 2> /dev/null || true
  rm -rf "$work" "$out/data"
}
trap cleanup EXIT

bash "$here/gen-config.sh" "$work/bundle" 127.0.0.1 "$LOGIN_USERS"
server_dir=$work/bundle/server
# The data goes to the out dir: a temporary directory may be in memory, where an
# fsync costs nothing.
sed -i "s|/opt/hearth|$server_dir|; s|/var/lib/hearth/data|$out/data|" "$server_dir/hearth.yaml"
cat "$work/bundle/ca.crt" /etc/ssl/certs/ca-certificates.crt > "$work/trust.pem"
# The samplers find a process by its name, and the host may run another hearth or k6.
ln -s "$hearth" "$work/flood-hearth"
ln -s "$k6" "$work/flood-k6"

log "starting hearth ($hearth) on CPUs $SERVER_CPUS"
(
  # shellcheck source=remote/env.sh
  . "$here/remote/env.sh"
  load_env "$server_dir/hearth.env"
  exec taskset -c "$SERVER_CPUS" "$work/flood-hearth" serve --config "$server_dir/hearth.yaml"
) > "$out/server.log" 2>&1 &
server=$!
pids+=("$server")
taskset -c "$K6_CPUS" bash "$here/sampler.sh" "$out/sampler.csv" "" flood-hearth &
pids+=("$!")
taskset -c "$K6_CPUS" bash "$here/sampler.sh" "$out/gen-sampler.csv" "" flood-k6 &
pids+=("$!")

ready() {
  curl -fsS -o /dev/null --max-time 4 --cacert "$work/bundle/ca.crt" \
    --resolve hearth.stress.test:8443:127.0.0.1 https://hearth.stress.test:8443/readyz 2> /dev/null
}
# Start-up hashes every seed user's password with Argon2id.
for _ in $(seq 1 600); do
  kill -0 "$server" 2> /dev/null || {
    tail -n 40 "$out/server.log" >&2
    die "hearth exited during start-up"
  }
  ! ready || break
  sleep 1
done
ready || die "hearth is not ready after 600 s"

# run_k6 <name> <VAR=value>...: one stress.js run. <out>/<name>.csv keeps the rows that
# analyze.py reads.
run_k6() {
  local name=$1 status=0
  shift
  (
    cd "$here/k6"
    # shellcheck source=remote/env.sh
    . "$here/remote/env.sh"
    load_env "$work/bundle/generator.env"
    exec env SSL_CERT_FILE="$work/trust.pem" VUS="$VUS" RAMP_S="$RAMP_S" \
      SUMMARY_OUT="$out/$name-summary.json" "$@" \
      taskset -c "$K6_CPUS" "$work/flood-k6" run -q --out "csv=$work/raw.csv" stress.js
  ) > "$out/$name-k6.txt" 2>&1 || status=$?
  kill -0 "$server" 2> /dev/null || die "hearth stopped during $name (see server.log)"
  [ -s "$out/$name-summary.json" ] || die "k6 wrote no summary for $name (see $name-k6.txt)"
  # A ramp past saturation may end k6 early, with a status of its own.
  [ "$status" = 0 ] || log "k6 ended $name with status $status (see $name-k6.txt)"
  grep -E '^(metric_name|journey_|dropped_iterations)' "$work/raw.csv" > "$out/$name.csv"
  rm "$work/raw.csv"
}

sustained=
for journey in login refresh introspect userinfo; do
  var=${journey^^}_SUSTAINED
  rate=${!var:-}
  if [ -z "$rate" ]; then
    ramp=${journey^^}_RAMP
    read -r start step steps <<< "${!ramp}"
    log "ramp $journey: $start/s, +$step/s, $steps steps of $RAMP_HOLD_S s"
    run_k6 "ramp-$journey" JOURNEY="$journey" START_RATE="$start" STEP_RATE="$step" STEPS="$steps" \
      HOLD_S="$RAMP_HOLD_S"
    # The p99 budget only sets the table's knees; the sustained rate here has no p99 limit.
    python3 "$here/analyze.py" --raw "$out/ramp-$journey.csv" --summary "$out/ramp-$journey-summary.json" \
      --sampler "$out/sampler.csv" --gen-sampler "$out/gen-sampler.csv" --journey "$journey" \
      --start-rate "$start" --step-rate "$step" --steps "$steps" --hold-s "$RAMP_HOLD_S" \
      --ramp-s "$RAMP_S" --budget-ms 1000 --out "$out/ramp-$journey.json" >> "$work/ramps.md"
    rate=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["error_free_rps"] or "")' \
      "$out/ramp-$journey.json")
    [ -n "$rate" ] || die "$journey served no ramp step without errors: lower ${ramp} (see ramp-$journey.json)"
    if [ "$rate" = $((start + step * (steps - 1))) ]; then
      # A login rate below the true one makes the goodput budget too easy.
      [ "$journey" != login ] || die "login served its last ramp step, so its sustained rate is unknown: raise LOGIN_RAMP"
      log "$journey served its last ramp step: its sustained rate may be higher than $rate/s"
      echo "- The \`$journey\` ramp ended before it reached saturation: $rate/s is a lower bound (\`$ramp\`)." \
        >> "$work/notes.md"
    fi
  fi
  log "$journey sustains $rate/s"
  echo "$var=$rate" >> "$out/rates.env"
  sustained+=${sustained:+,}$journey:$rate
done

log "flood, steps of $FLOOD_HOLD_S s, at twice and half of $sustained"
run_k6 flood JOURNEY=login-flood SUSTAINED="$sustained" SIDE_GROUPS="${SIDE_GROUPS:-}" HOLD_S="$FLOOD_HOLD_S"

status=0
python3 "$here/flood.py" --raw "$out/flood.csv" --summary "$out/flood-summary.json" \
  --sampler "$out/sampler.csv" --gen-sampler "$out/gen-sampler.csv" --out "$out/flood.json" \
  > "$work/flood.md" || status=$?
[ -s "$work/flood.md" ] || die "flood.py gave no verdict"
{
  echo "# Login flood"
  echo
  echo "- Binary: \`$hearth\` ($("$hearth" --version 2> /dev/null | head -n 1))"
  echo "- CPU: $(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -n 1); server on $SERVER_CPUS, k6 on $K6_CPUS"
  echo "- Load average at the end: $(cut -d' ' -f1-3 /proc/loadavg)"
  echo "- Sustained rates (/s): $sustained"
  [ ! -s "$work/notes.md" ] || cat "$work/notes.md"
  echo
  cat "$work/flood.md"
  [ ! -s "$work/ramps.md" ] || printf '\n## Ramps\n\n%s\n' "$(cat "$work/ramps.md")"
} | tee "$out/report.md"
exit "$status"
