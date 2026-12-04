#!/usr/bin/env bash
# Tests the AWS side of cluster-learner.sh (cluster-membership-changes 4.4): what
# it launches, and the cost stop that takes the round down.
#
#   case 1  up: the five ledger entries are open before the first launch; node 1
#           (cloud.sh's server) and nodes 2-4 are c7i.large, the generator
#           c7i.xlarge, each with a 40 GB root volume and a lifetime of at most
#           LIFETIME_MIN from the start of `up`; the peer port 7443 is open
#           inside the group; run.env names nodes 1-4
#   case 2  check: within the limits, nothing happens
#   case 3  check at STOP_USD (the clock moved 4 h on): the round goes down, the
#           ledger is closed at that moment and stops growing
#   case 4  check after DEADLINE_MIN: the round goes down
#   case 5  down that leaves something over: reported, and the ledger stays open
#   case 6  refused: a run id used before, .build/HOLD-DOWN, a deadline at or
#           after the lifetime
#   case 7  all: a step that fails after up takes the round down and closes the
#           ledger; `all` on a used run id goes down for nothing
#
# Fakes (written below) stand in for aws, ssh, scp, ssh-keygen, curl and sleep;
# nothing reaches AWS. The addresses they hand out are made at run time. The
# remote steps (install, seed, form, measure) are not run here; see
# loadtest/live/README.md for how they were rehearsed.
#
# Usage: bash loadtest/live/test_cluster_learner.sh [keep]   (keep: leave the
# temporary tree, with each case's output and aws calls, and print its path)
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d)
[ "${1:-}" = keep ] && echo "tree: $tmp" || trap 'rm -rf "$tmp"' EXIT

failures=0
fail() {
  echo "FAIL: $*"
  failures=$((failures + 1))
}
pass() { echo "ok: $*"; }

mkdir -p "$tmp/bin"
# Each call: one line "CALL", then one argument per line. FAKE_LEFTOVER=1: a
# volume is left over after down.
cat > "$tmp/bin/aws" << 'EOF'
#!/usr/bin/env bash
{ echo CALL; printf '%s\n' "$@"; } >> "$FAKE_AWS_LOG"
n=$(($(grep -c '^CALL$' "$FAKE_AWS_LOG")))
case " $* " in
  *" run-instances "*)
    [ -f "$FAKE_LEDGER" ] && wc -l < "$FAKE_LEDGER" >> "$FAKE_AWS_LOG.ledger-at-launch"
    echo "i-fake$n" ;;
  *" terminate-instances "*) touch "$FAKE_AWS_LOG.terminated" ;;
  *" describe-instances "*"--instance-ids"*)
    printf 'running %s %s\n' "$(printf '%d.%d.%d.%d' 198 51 100 $((n % 250)))" \
      "$(printf '%d.%d.%d.%d' 172 31 0 $((n % 250)))" ;;
  *" describe-instances "*)
    [ -e "$FAKE_AWS_LOG.terminated" ] || echo "i-fake1 i-fake2" ;;
  *" describe-volumes "*) [ "${FAKE_LEFTOVER:-}" != 1 ] || echo vol-fake ;;
  *" sts get-caller-identity "*) echo "arn:aws:iam::ACCOUNT:user/hearth-stress-runner" ;;
  *" ssm get-parameter "*) echo ami-fake ;;
  *" describe-vpcs "*) echo vpc-fake ;;
  *" describe-subnets "*) echo subnet-fake ;;
  *" create-security-group "*) echo sg-fake ;;
esac
exit 0
EOF
printf '#!/usr/bin/env bash\nexit 0\n' > "$tmp/bin/sleep"
printf '#!/usr/bin/env bash\nexit 0\n' > "$tmp/bin/ssh"
printf '#!/usr/bin/env bash\nexit 0\n' > "$tmp/bin/scp"
cat > "$tmp/bin/ssh-keygen" << 'EOF'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do [ "$1" = -f ] && { touch "$2" "$2.pub"; }; shift; done
EOF
printf '#!/usr/bin/env bash\nprintf "%%d.%%d.%%d.%%d\\n" 203 0 113 7\n' > "$tmp/bin/curl"
chmod +x "$tmp/bin"/*

# A copy of the tree the driver needs, so its .build/ and results/ are the copy's.
mkdir -p "$tmp/repo/loadtest/live" "$tmp/repo/loadtest/compare/aws"
cp "$here/cluster-learner.sh" "$here/cloud.sh" "$here/provider-aws.sh" "$tmp/repo/loadtest/live/"
cp "$repo/loadtest/compare/aws/cost.py" "$repo/loadtest/compare/aws/prices.json" \
  "$tmp/repo/loadtest/compare/aws/"
live=$tmp/repo/loadtest/live

# Runs the driver. $1: case name (its aws log is $tmp/<name>.log); the rest:
# env assignments; then "--" and the driver's arguments.
run_case() {
  local name=$1
  shift
  local envs=()
  while [ "$1" != -- ]; do envs+=("$1"); shift; done
  shift
  touch "$tmp/$name.log"
  env -u AWS_MAX_HOURS -u AWS_MAX_MINUTES -u SERVER_MAX_MINUTES -u GENERATOR_MAX_MINUTES \
    -u SERVER_DATA_GB -u SERVER_DATA_SNAPSHOT -u COST_NOW -u STOP_USD -u DEADLINE_MIN -u LIFETIME_MIN \
    PATH="$tmp/bin:$PATH" FAKE_AWS_LOG="$tmp/$name.log" AWS_PROFILE=hearth-stress \
    "${envs[@]}" bash "$live/cluster-learner.sh" "$@" > "$tmp/$name.out" 2>&1
}

# The run-instances calls of log $1, one paragraph each.
launches() {
  awk '/^CALL$/ {if (keep) print ""; keep = 0; next} $0 == "run-instances" {keep = 1} keep' "$1"
}
# The value after flag $2 in paragraph $1.
flag() { grep -A1 -x -- "$2" <<< "$1" | tail -n 1; }

# case 1
ledger=$live/.build/learner-r1/ledger.jsonl
run_case up STRESS_RUN=r1 FAKE_LEDGER="$ledger" -- up
rc=$?
[ "$rc" = 0 ] && pass "up finishes" || fail "up exited $rc: $(tail -n 5 "$tmp/up.out")"
first=$(head -n 1 "$tmp/up.log.ledger-at-launch" 2> /dev/null)
[ "${first:-0}" = 5 ] && pass "five ledger entries open before the first launch" \
  || fail "ledger lines at the first launch: ${first:-none}"
ok=1 count=0
while IFS= read -r -d '' para; do
  count=$((count + 1))
  name=$(grep -o 'Key=Name,Value=[^}]*' <<< "$para" | head -n 1 | cut -d= -f3)
  type=$(flag "$para" --instance-type)
  minutes=$(grep -o 'shutdown, -h, "+[0-9]*"' <<< "$para" | grep -o '[0-9]*')
  case $name in
    *-gen1) want=c7i.xlarge ;;
    *-server | *-node[234]) want=c7i.large ;;
    *) fail "unexpected instance $name"; ok=0; continue ;;
  esac
  [ "$type" = "$want" ] || { fail "$name is $type, want $want"; ok=0; }
  grep -q 'DeviceName=/dev/sda1,Ebs={VolumeSize=40,' <<< "$para" || { fail "$name: root volume not 40 GB"; ok=0; }
  [ -n "$minutes" ] && [ "$minutes" -le 180 ] && [ "$minutes" -ge 170 ] \
    || { fail "$name: lifetime ${minutes:-none} min"; ok=0; }
  grep -qx terminate <<< "$(flag "$para" --instance-initiated-shutdown-behavior)" \
    || { fail "$name: not terminated on shutdown"; ok=0; }
done < <(launches "$tmp/up.log" | awk 'BEGIN {RS = ""; ORS = "\0"} {print}')
[ "$count" = 5 ] || { fail "$count launches, want 5"; ok=0; }
[ "$ok" = 1 ] && pass "nodes c7i.large, generator c7i.xlarge, 40 GB, lifetime <= 180 min, terminate"
for name in server gen1 node2 node3 node4; do
  launches "$tmp/up.log" | grep -q "Value=hearth-stress-r1-$name}" || fail "no instance hearth-stress-r1-$name"
done
grep -q 'IpProtocol=tcp,FromPort=7443,ToPort=7443,UserIdGroupPairs=\[{GroupId=sg-fake}\]' "$tmp/up.log" \
  && pass "peer port 7443 open inside the group only" || fail "7443 not opened"
env_file=$live/.build/run-r1/run.env
ok=1
for i in 1 2 3 4; do
  for f in ID PUBLIC PRIVATE; do grep -q "^NODE${i}_$f=." "$env_file" || ok=0; done
done
[ "$ok" = 1 ] && pass "run.env names nodes 1-4" || fail "run.env: $(grep NODE "$env_file")"

# case 2
run_case check STRESS_RUN=r1 -- check
[ $? = 0 ] && grep -q 'within the limits' "$tmp/check.out" && ! grep -q terminate-instances "$tmp/check.log" \
  && pass "check within the limits does nothing" || fail "check: $(cat "$tmp/check.out")"

# case 3
later=$(($(date +%s) + 4 * 3600))
run_case stop STRESS_RUN=r1 COST_NOW="$later" -- check
rc=$?
[ "$rc" = 3 ] && pass "check at STOP_USD exits 3" || fail "check at STOP_USD exited $rc"
grep -q '^terminate-instances$' "$tmp/stop.log" && pass "the stop terminates the instances" \
  || fail "no terminate-instances after the stop"
grep -q 'left over (must be empty): nothing' "$tmp/stop.out" && pass "the stop reports an empty left-over list" \
  || fail "no left-over report: $(tail -n 5 "$tmp/stop.out")"
cost() { COST_NOW=$1 python3 -I "$repo/loadtest/compare/aws/cost.py" check "$ledger" 1000000; }
at_stop=$(cost "$later")
much_later=$(cost $((later + 10 * 3600)))
[ "$at_stop" = "$much_later" ] && pass "the ledger is closed at the stop (\$$at_stop)" \
  || fail "the ledger grows after the stop: \$$at_stop then \$$much_later"
python3 -I -c 'import sys; t = float(sys.argv[1]); sys.exit(0 if 2.0 <= t < 2.6 else 1)' "$at_stop" \
  && pass "5 instances for 4 h cost about \$2.33" || fail "4 h cost \$$at_stop"

# case 4
run_case up2 STRESS_RUN=r2 -- up > /dev/null
echo $(($(date +%s) - 170 * 60)) > "$live/.build/learner-r2/up_at"
run_case deadline STRESS_RUN=r2 -- check
rc=$?
[ "$rc" = 3 ] && grep -q '^terminate-instances$' "$tmp/deadline.log" \
  && pass "check after DEADLINE_MIN takes the round down" || fail "deadline: exit $rc"

# case 5
run_case up3 STRESS_RUN=r3 -- up > /dev/null
run_case leftover STRESS_RUN=r3 FAKE_LEFTOVER=1 -- down
rc=$?
[ "$rc" != 0 ] && grep -q 'LEFT OVER IS NOT EMPTY' "$tmp/leftover.out" && grep -q vol-fake "$tmp/leftover.out" \
  && pass "a left-over volume is reported" || fail "left over: exit $rc, $(tail -n 3 "$tmp/leftover.out")"
[ ! -e "$live/.build/learner-r3/ledger.closed" ] && pass "the ledger stays open while something is left over" \
  || fail "the ledger was closed with a left-over volume"

# case 6
run_case again STRESS_RUN=r1 -- up
[ $? != 0 ] && ! grep -q '^run-instances$' "$tmp/again.log" && pass "a used run id is refused before any launch" \
  || fail "a used run id was not refused"
touch "$live/.build/HOLD-DOWN"
run_case hold STRESS_RUN=r4 -- up
[ $? != 0 ] && ! grep -q '^run-instances$' "$tmp/hold.log" && pass "HOLD-DOWN is refused before any launch" \
  || fail "HOLD-DOWN was not refused"
rm -f "$live/.build/HOLD-DOWN"
run_case late STRESS_RUN=r5 DEADLINE_MIN=180 -- up
[ $? != 0 ] && ! grep -q '^run-instances$' "$tmp/late.log" && pass "a deadline at the lifetime is refused" \
  || fail "DEADLINE_MIN=LIFETIME_MIN was not refused"

# case 7 (the fake ssh answers nothing, so the seed finds no seed users and fails)
run_case all STRESS_RUN=r6 -- all
rc=$?
[ "$rc" != 0 ] && grep -q '^terminate-instances$' "$tmp/all.log" && [ -e "$live/.build/learner-r6/down.done" ] \
  && [ -e "$live/.build/learner-r6/ledger.closed" ] && pass "a failure after up takes the round down" \
  || fail "all after a failure: exit $rc, $(tail -n 3 "$tmp/all.out")"
run_case allagain STRESS_RUN=r6 -- all
[ $? != 0 ] && ! grep -q -e '^run-instances$' -e '^terminate-instances$' "$tmp/allagain.log" \
  && pass "all on a used run id launches and terminates nothing" || fail "all on a used run id: $(tail -n 3 "$tmp/allagain.out")"

if [ "$failures" -gt 0 ]; then
  echo "$failures failed"
  exit 1
fi
echo "all passed"
