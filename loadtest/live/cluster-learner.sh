#!/usr/bin/env bash
# The learner round of cluster-membership-changes task 4.4, on AWS: a 3-voter
# cluster whose store holds 1,000,000 users gets a fourth node, added as a
# learner and promoted. The round records the catch-up time and the anonymous
# RSS rise of the leader and of the learner (learner_rss.py: PASS when neither
# rises more than 512 MiB).
#
#   cluster-learner.sh up        node 1 (cloud.sh's "server") and a generator
#                                through `cloud.sh up`, then nodes 2-4; all
#                                c7i.large but the c7i.xlarge generator, 40 GB
#                                gp3 each, peer port 7443 open inside the group
#   cluster-learner.sh install   the release binary on each node, from GitHub:
#                                its sha256 must be the pinned one and the
#                                release's SHA256SUMS must list it
#   cluster-learner.sh seed      node 1 alone: the operator (jepsen/scripts/
#                                seed-store.sh), then USERS users through the bulk
#                                import from the generator (the #647 method);
#                                waits for the store to settle, stops, keeps a copy
#   cluster-learner.sh form      a system-realm token (1 h) from node 1's store,
#                                the store copied to nodes 2 and 3, the cluster
#                                configs (gen-cluster.sh) on all four; starts
#                                nodes 1-3 and waits for a leader
#   cluster-learner.sh measure   samplers on the four nodes, the members poller
#                                on a follower; IDLE_S idle; node 4 started with
#                                an empty store; the add and the promote
#                                (remote/learner-change.sh); AFTER_S more
#   cluster-learner.sh collect   fetch the samples, logs and events into
#                                results/<run>/learner and run learner_rss.py
#   cluster-learner.sh down      cloud.sh down, then close the cost ledger
#   cluster-learner.sh all       up to collect, then down (always, once up ran)
#   cluster-learner.sh check     the cost and deadline check alone
#   cluster-learner.sh cost      the running total
#
# Environment (default):
#   STRESS_RUN      the run id (required); a run id is used once
#   STOP_USD        2.00  the running total that stops the round: every phase
#                         and a watchdog (every 60 s during `all`) check it, and
#                         at it the round goes down
#   DEADLINE_MIN    165   minutes after `up` started at which the round goes
#                         down, whatever it is doing
#   LIFETIME_MIN    180   each instance shuts down and terminates by itself this
#                         many minutes after `up` started (user data), even if
#                         this driver is gone: 5 instances for 3 h cost $1.75
#   USERS           1000000
#   IDLE_S          300   the formed cluster idles this long first
#   WARM_S          120   node 4 runs this long before the baseline
#   BASELINE_S      60    the baseline before the add (learner_rss.py's)
#   AFTER_S         300   sampling after the promote (learner_rss.py's)
#   ADD_WAIT        15m   the add's --add-wait
#
# The binary is the v4.18.0 release asset hearth-linux-amd64, downloaded on the
# nodes only. Secrets (the bundle, the token) stay in .build/ and on the nodes;
# the token never comes back to this machine. results/<run>/ (git-ignored)
# holds addresses; the perf report must not.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)

: "${STRESS_RUN:?set STRESS_RUN to the run id}"
[[ $STRESS_RUN =~ ^[0-9A-Za-z-]+$ ]] || { echo "STRESS_RUN may hold only letters, digits and -" >&2; exit 2; }
STOP_USD=${STOP_USD:-2.00}
DEADLINE_MIN=${DEADLINE_MIN:-165}
LIFETIME_MIN=${LIFETIME_MIN:-180}
USERS=${USERS:-1000000}
IDLE_S=${IDLE_S:-300}
WARM_S=${WARM_S:-120}
BASELINE_S=${BASELINE_S:-60}
AFTER_S=${AFTER_S:-300}
ADD_WAIT=${ADD_WAIT:-15m}
for var in DEADLINE_MIN LIFETIME_MIN USERS IDLE_S WARM_S BASELINE_S AFTER_S; do
  [[ ${!var} =~ ^[1-9][0-9]*$ ]] || { echo "$var must be a positive integer" >&2; exit 2; }
done
[[ $STOP_USD =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "STOP_USD must be a number" >&2; exit 2; }
[ "$DEADLINE_MIN" -lt "$LIFETIME_MIN" ] || { echo "DEADLINE_MIN must be below LIFETIME_MIN" >&2; exit 2; }

release=v4.18.0
release_version=4.18.0
release_url=https://github.com/hearth-auth/hearth/releases/download/$release
binary_sha256=dd28489759740f8172db0f1cda9d6fbeacbf5191a0afb17155996a02de4aca86
operator_email=operator@hearth.stress.test
node_type=c7i.large
gen_type=c7i.xlarge
disk_gb=40

# cloud.sh's settings, read when it is sourced; `up` runs it as a command.
export PROVIDER=aws SERVER_SIZE=$node_type GENERATOR_SIZE=$gen_type GENERATORS=1 \
  AWS_DISK_GB=$disk_gb AWS_MAX_MINUTES=$LIFETIME_MIN LOGIN_USERS=10 STRESS_RUN
# shellcheck source=cloud.sh
. "$here/cloud.sh"

state=$here/.build/learner-$STRESS_RUN
ledger=$state/ledger.jsonl
cost() { python3 -I "$repo/loadtest/compare/aws/cost.py" "$@"; }
et() { TZ=America/New_York date -d "@${1%.*}" +'%Y-%m-%d %-I:%M:%S %p %Z'; }
clog() { printf 'learner %s: %s\n' "$(TZ=America/New_York date +'%-I:%M:%S %p %Z')" "$*" >&2; }
total() { cost check "$ledger" 1000000; }
phase() {
  clog "PHASE $1 (cost so far \$$(total))"
  printf '%s %s\n' "$1" "$(date +%s)" >> "$state/phases"
}

# Every node's addresses, from run.env: node 1 is cloud.sh's server.
node_pub() { local v=NODE${1}_PUBLIC; echo "${!v}"; }
node_priv() { local v=NODE${1}_PRIVATE; echo "${!v}"; }
on() { local i=$1; shift; ssh_to "$(node_pub "$i")" "$@"; }
# Runs "$@ <i>" for nodes $NODES (default 1-4) at once; fails if one fails.
each_node() {
  local pids=() i rc=0
  for i in ${NODES:-1 2 3 4}; do
    "$@" "$i" &
    pids+=($!)
  done
  for i in "${pids[@]}"; do wait "$i" || rc=1; done
  return "$rc"
}

# The round stops at STOP_USD or DEADLINE_MIN: down, then exit 3.
within_limits() {
  local up_at
  up_at=$(cat "$state/up_at" 2> /dev/null || date +%s)
  cost check "$ledger" "$STOP_USD" > /dev/null \
    && [ $(($(date +%s) - up_at)) -lt $((DEADLINE_MIN * 60)) ]
}
guard() {
  within_limits && return 0
  clog "STOP: the total is \$$(total) (stop at \$$STOP_USD) or $DEADLINE_MIN min have passed since up; going down"
  touch "$state/STOPPED"
  cmd_down
  exit 3
}
# Sleeps $1 s, checking the limits every minute.
guarded_sleep() {
  local left=$1
  while [ "$left" -gt 0 ]; do
    sleep "$((left < 60 ? left : 60))"
    left=$((left - 60))
    guard
  done
}

ledger_ids() { echo "$STRESS_RUN-node1 $STRESS_RUN-gen1 $STRESS_RUN-node2 $STRESS_RUN-node3 $STRESS_RUN-node4"; }

cmd_up() {
  [ ! -e "$build/run-$STRESS_RUN" ] || die "run $STRESS_RUN exists already; a run id is used once"
  [ ! -e "$state" ] || die "$state exists already; a run id is used once"
  [ ! -e "$here/.build/HOLD-DOWN" ] || die "$here/.build/HOLD-DOWN exists: cloud.sh down would leave this round up"
  umask 077
  mkdir -p "$state"
  date +%s > "$state/up_at"
  went_up=1
  phase up
  # Opened before the launch, closed after `down` confirms: never under the bill.
  local id
  for id in $(ledger_ids); do
    case $id in
      *-gen1) cost start "$ledger" instance "$id" "$gen_type" "$disk_gb" ;;
      *) cost start "$ledger" instance "$id" "$node_type" "$disk_gb" ;;
    esac
  done
  AWS_EXTRA_PORTS=7443 AWS_PURPOSE=c6-learner "$here/cloud.sh" up
  load_run
  local i line nid npub npriv minutes
  printf 'NODE1_ID=%s\nNODE1_PUBLIC=%s\nNODE1_PRIVATE=%s\n' \
    "$SERVER_ID" "$SERVER_PUBLIC" "$SERVER_PRIVATE" >> "$run/run.env"
  for i in 2 3 4; do
    # Each instance ends LIFETIME_MIN after `up` started, as nodes 1 and gen1 do.
    minutes=$((LIFETIME_MIN - ($(date +%s) - $(cat "$state/up_at") + 59) / 60))
    [ "$minutes" -ge 30 ] || die "too little lifetime left for node $i ($minutes min)"
    line=$(AWS_PURPOSE=c6-learner create_droplet "$TAG-node$i" "$node_type" "$minutes")
    read -r nid npub npriv <<< "$line"
    printf 'NODE%s_ID=%s\nNODE%s_PUBLIC=%s\nNODE%s_PRIVATE=%s\n' \
      "$i" "$nid" "$i" "$npub" "$i" "$npriv" >> "$run/run.env"
  done
  load_run
  for i in 2 3 4; do wait_ssh "$(node_pub "$i")"; done
  clog "up: nodes 1-4 and the generator run"
}

# The unit of cloud.sh deploy, and the files' modes.
install_unit() {
  on "$1" "set -e
    chmod 0755 /opt/hearth/hearth
    chown -R root:hearth /opt/hearth/tls /opt/hearth/peer /opt/hearth/hearth.yaml /opt/hearth/hearth.env
    chmod 0750 /opt/hearth/tls /opt/hearth/peer
    chmod 0644 /opt/hearth/tls/https.crt /opt/hearth/ca.crt
    chmod 0640 /opt/hearth/tls/https.key /opt/hearth/hearth.env /opt/hearth/hearth.yaml
    [ ! -e /opt/hearth/peer/peer.key ] || { chmod 0640 /opt/hearth/peer/peer.key; chmod 0644 /opt/hearth/peer/peer.crt /opt/hearth/peer/ca.crt; }
    cat > /etc/systemd/system/hearth.service << 'EOF'
[Unit]
Description=Hearth (cluster learner round)
After=network-online.target
[Service]
User=hearth
Group=hearth
EnvironmentFile=/opt/hearth/hearth.env
ExecStart=/opt/hearth/hearth serve -c /opt/hearth/hearth.yaml
WorkingDirectory=/var/lib/hearth
LimitNOFILE=1048576
# A crash or an out-of-memory kill is a result: do not hide it by restarting.
Restart=no
StandardOutput=append:/opt/hearth/out/hearth.log
StandardError=append:/opt/hearth/out/hearth.log
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload"
}

install_node() {
  local i=$1
  on "$i" "set -e
    id hearth > /dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin hearth
    mkdir -p /opt/hearth/tls /opt/hearth/peer /opt/hearth/out /var/lib/hearth
    chown hearth:hearth /var/lib/hearth
    cd /opt/hearth
    curl -fsSL --retry 3 -o hearth.download $release_url/hearth-linux-amd64
    curl -fsSL --retry 3 -o SHA256SUMS $release_url/SHA256SUMS
    got=\$(sha256sum hearth.download | cut -d' ' -f1)
    [ \"\$got\" = $binary_sha256 ] || { echo \"node $i: sha256 \$got is not the pinned one\" >&2; exit 1; }
    listed=\$(awk '\$2 == \"hearth-linux-amd64\" || \$2 == \"*hearth-linux-amd64\" {print \$1}' SHA256SUMS)
    [ \"\$listed\" = $binary_sha256 ] || { echo \"node $i: SHA256SUMS lists '\$listed'\" >&2; exit 1; }
    install -m 0755 hearth.download hearth
    rm -f hearth.download
    ./hearth --version | grep -q '$release_version' || { echo \"node $i: \$(./hearth --version)\" >&2; exit 1; }
    grep -q -a -F 'finished a snapshot install that a stopped process left unfinished' hearth
    grep -q -a -F 'membership change: log purged up to the snapshot; the learner will install it' hearth
    ./hearth cluster members --help > /dev/null"
  scp_to "$(node_pub "$i")" /opt/hearth/ "$here/sampler.sh" "$here/remote/members-poll.sh" \
    "$here/remote/learner-change.sh"
  on "$i" "chmod 0755 /opt/hearth/*.sh"
}

cmd_install() {
  load_run
  guard
  phase install
  each_node install_node || die "installing the binary failed on a node"
  local rdir=$results/learner i
  mkdir -p "$rdir"
  {
    echo "run: $RUN_ID ($(et "$(cat "$state/up_at")"))"
    echo "binary: $release hearth-linux-amd64, sha256 $binary_sha256 (pinned; the release's SHA256SUMS lists the same)"
    echo "tooling revision: $(git -C "$repo" rev-parse HEAD)"
    for i in 1 2 3 4; do
      echo "node $i: $node_type $(on "$i" "nproc; awk '/^MemTotal/ {print \$2\" kB\"}' /proc/meminfo; grep -m1 'model name' /proc/cpuinfo | cut -d: -f2; uname -r; /opt/hearth/hearth --version; sha256sum /opt/hearth/hearth | cut -c1-16; chronyc tracking 2> /dev/null | grep -E '^(System time|Leap status)'" | tr '\n' ' ')"
    done
    echo "generator: $gen_type"
  } > "$rdir/inventory.txt"
  clog "installed $release on nodes 1-4 (sha256 and SHA256SUMS checked)"
}

# Seeds node 1 alone (no cluster: section): the operator, then the users.
cmd_seed() {
  load_run
  guard
  phase seed
  local rdir=$results/learner
  mkdir -p "$rdir"
  [ -d "$run/bundle" ] || "$here/gen-config.sh" "$run/bundle" "$(node_priv 1)" "$login_users"
  [ -d "$run/cluster" ] || "$here/gen-cluster.sh" "$run/cluster" "$run/bundle/server/hearth.yaml" \
    "$(node_priv 1)" "$(node_priv 2)" "$(node_priv 3)" "$(node_priv 4)"
  scp_to "$(node_pub 1)" /opt/hearth/ "$run/bundle/ca.crt" "$run/bundle/server/hearth.yaml" \
    "$run/bundle/server/hearth.env" "$repo/jepsen/scripts/seed-store.sh"
  scp_to "$(node_pub 1)" /opt/hearth/tls/ "$run/bundle/server/tls/https.crt" "$run/bundle/server/tls/https.key"
  install_unit 1
  # The verification link is built from onboarding.base_url, else from the bind
  # address (0.0.0.0: https://localhost, which neither the certificate nor the
  # allowed hosts name): the seed's own config sets it to the address the seed
  # dials. The node then runs on the bundle's config.
  clog "seed: the operator account (seed-store.sh)"
  on 1 "set -e
    [ ! -e /var/lib/hearth/data ] || { echo 'node 1 has a store already' >&2; exit 1; }
    { cat /opt/hearth/hearth.yaml; printf 'onboarding:\n  base_url: \"https://127.0.0.1:8443\"\n'; } > /root/seed.yaml
    set -a; . /opt/hearth/hearth.env; set +a
    HEARTH=/opt/hearth/hearth SEED_CONFIG=/root/seed.yaml SEED_DATA_DIR=/var/lib/hearth/data \
      SEED_URL=https://127.0.0.1:8443 SEED_CA=/opt/hearth/ca.crt \
      OPERATOR_EMAIL=$operator_email OPERATOR_PASSWORD=\$(openssl rand -hex 16) \
      REALM=stress REALM_ADMIN_EMAIL=seedadmin@hearth.stress.test REALM_ADMIN_PASSWORD=\$(openssl rand -hex 16) \
      TOKEN_TTL=1m SEED_LOG=/opt/hearth/out/seed.log bash /opt/hearth/seed-store.sh > /dev/null
    rm -f /root/seed.yaml
    chown -R hearth:hearth /var/lib/hearth
    systemctl start hearth"
  clog "seed: the generator (k6 $k6_version)"
  install_generator "$GEN_PUBLIC" "$run/bundle"
  local ready=0 seeded=0
  for _ in $(seq 1 120); do
    if hearth_ready; then ready=1; break; fi
    on 1 "systemctl is-active --quiet hearth" || die "node 1 stopped during start-up"
    sleep 5
  done
  [ "$ready" = 1 ] || die "node 1 did not become ready"
  for _ in $(seq 1 60); do
    seeded=$(on 1 "cat /opt/hearth/out/seed.log /opt/hearth/out/hearth.log | grep -c 'created seed user'" || true)
    [ "${seeded:-0}" -lt $((login_users + 1)) ] || break
    sleep 5
  done
  [ "${seeded:-0}" -ge $((login_users + 1)) ] || die "only ${seeded:-0} of $((login_users + 1)) seed users"
  local code
  code=$(ssh_to "$GEN_PUBLIC" "curl -s -o /dev/null -w '%{http_code}' -X POST --cacert /opt/stress/trust.pem \
    --resolve hearth.stress.test:8443:$(node_priv 1) https://hearth.stress.test:8443/admin/bootstrap")
  [ "$code" = 404 ] || die "POST /admin/bootstrap answered $code: not a production build"
  guard
  clog "seed: import $USERS users"
  cmd_import 0 "$USERS" | tee "$rdir/import.json"
  python3 -I -c 'import json, sys
r = json.load(open(sys.argv[1]))
sys.exit(0 if r["users"] == int(sys.argv[2]) and r["failed"] == 0 else 1)' "$rdir/import.json" "$USERS" \
    || die "the import did not create $USERS users without a failure"
  guard
  clog "seed: waiting for the store to settle"
  on 1 "SETTLE_MAX_S=1800; t0=\$(date +%s); last=''; quiet=0
    while [ \"\$quiet\" -lt 60 ]; do
      now=\$(find /var/lib/hearth -type f -printf '%p %s %T@\n' | sort | md5sum)
      if [ \"\$now\" = \"\$last\" ]; then quiet=\$((quiet + 10)); else quiet=0; last=\$now; fi
      [ \$((\$(date +%s) - t0)) -lt \"\$SETTLE_MAX_S\" ] || { echo 'settle: the store still changes' >&2; exit 1; }
      [ \"\$quiet\" -ge 60 ] || sleep 10
    done
    echo \"settled \$((\$(date +%s) - t0 - 60)) s after the import\"" | tee "$rdir/settle.txt"
  on 1 "set -e
    systemctl stop hearth
    echo \"stop result: \$(systemctl show -p Result --value hearth)\"
    rm -rf /var/lib/hearth/data.base
    cp -a /var/lib/hearth/data /var/lib/hearth/data.base
    echo \"store: \$(du -sb /var/lib/hearth/data | cut -f1) bytes\"" | tee "$rdir/store.txt"
  clog "seed done: $USERS users on node 1, stopped; a copy in data.base"
}

# The members answer, through node $1 (a voter's own HTTPS port).
members_json() {
  on "$1" "curl -s --max-time 5 --cacert /opt/hearth/ca.crt -H \"Authorization: Bearer \$(cat /root/learner-token)\" \
    -H 'X-Realm-ID: 00000000-0000-0000-0000-000000000000' https://127.0.0.1:8443/admin/cluster/members"
}
jfield() { python3 -I -c 'import json, sys
try:
    m = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
print(eval(sys.argv[1], {}, {"m": m}))' "$1"; }

# Over the private network with a key made on node 1 for this copy only (cloud.sh
# move-store's way): the run's own key never leaves this machine.
copy_store_to() {
  local i=$1
  on "$i" "cat >> /root/.ssh/authorized_keys" < "$state/copy_key.pub"
  on 1 "tar -C / -cf - var/lib/hearth/data root/learner-token \
    | ssh -i /root/.ssh/learner_copy -o StrictHostKeyChecking=accept-new -o BatchMode=yes \
      root@$(node_priv "$i") 'rm -rf /var/lib/hearth/data && tar -C / -xpf -'"
  on "$i" "sed -i '/learner-copy/d' /root/.ssh/authorized_keys; chown -R hearth:hearth /var/lib/hearth; chmod 0600 /root/learner-token"
}

install_config() {
  local i=$1
  if [ "$i" != 1 ]; then
    scp_to "$(node_pub "$i")" /opt/hearth/ "$run/bundle/ca.crt" "$run/bundle/server/hearth.env"
    scp_to "$(node_pub "$i")" /opt/hearth/tls/ "$run/bundle/server/tls/https.crt" \
      "$run/bundle/server/tls/https.key"
  fi
  scp_to "$(node_pub "$i")" /opt/hearth/ "$run/cluster/node$i/hearth.yaml"
  scp_to "$(node_pub "$i")" /opt/hearth/peer/ "$run/cluster/node$i/peer/ca.crt" \
    "$run/cluster/node$i/peer/peer.crt" "$run/cluster/node$i/peer/peer.key"
  install_unit "$i"
  on "$i" "set -a; . /opt/hearth/hearth.env; set +a
    runuser -u hearth -- /opt/hearth/hearth config validate /opt/hearth/hearth.yaml > /opt/hearth/out/validate.txt 2>&1 \
      || { cat /opt/hearth/out/validate.txt >&2; exit 1; }"
}

cmd_form() {
  load_run
  guard
  phase form
  clog "form: a system-realm token (1 h) from node 1's store, before it holds raft.db"
  on 1 "set -e
    [ ! -e /var/lib/hearth/data/raft.db ] || { echo 'node 1 holds raft.db already' >&2; exit 1; }
    set -a; . /opt/hearth/hearth.env; set +a
    umask 077
    /opt/hearth/hearth admin token --config /opt/hearth/hearth.yaml --data-dir /var/lib/hearth/data \
      --user $operator_email --ttl 1h > /root/learner-token 2> /opt/hearth/out/token.log
    date +%s > /root/learner-token.minted
    chown -R hearth:hearth /var/lib/hearth"
  on 1 "cat /root/learner-token.minted" > "$state/token_minted"
  clog "form: the store to nodes 2 and 3"
  on 1 "rm -f /root/.ssh/learner_copy /root/.ssh/learner_copy.pub
    ssh-keygen -q -t ed25519 -N '' -C learner-copy -f /root/.ssh/learner_copy
    cat /root/.ssh/learner_copy.pub" > "$state/copy_key.pub"
  NODES="2 3" each_node copy_store_to || die "copying the store failed"
  on 1 "rm -f /root/.ssh/learner_copy /root/.ssh/learner_copy.pub"
  each_node install_config || die "a node's cluster config is not valid"
  on 4 "[ ! -e /var/lib/hearth/data ]" || die "node 4 has a store; it must start empty"
  clog "form: starting nodes 1-3"
  NODES="1 2 3" each_node on_start || die "starting nodes 1-3 failed"
  local i leader="" ready
  for _ in $(seq 1 60); do
    leader=$(members_json 2 | jfield 'm["leader_id"] if m.get("leader_id") and len(m["voters"]) == 3 else ""' 2> /dev/null || true)
    ready=0
    for i in 1 2 3; do
      [ "$(on "$i" "curl -s -o /dev/null -w '%{http_code}' --max-time 3 --cacert /opt/hearth/ca.crt https://127.0.0.1:8443/readyz" || true)" = 200 ] \
        && ready=$((ready + 1))
    done
    [ -z "$leader" ] || [ "$ready" != 3 ] || break
    for i in 1 2 3; do on "$i" "systemctl is-active --quiet hearth" || die "node $i stopped"; done
    sleep 10
  done
  [ -n "$leader" ] && [ "$ready" = 3 ] || die "no leader with three ready voters (leader '$leader', $ready ready)"
  echo "$leader" > "$state/leader_formed"
  clog "cluster formed: 3 voters, leader node $leader, all ready"
}
on_start() { on "$1" "systemctl start hearth"; }

cmd_measure() {
  load_run
  guard
  phase measure
  local leader poll i
  leader=$(members_json 2 | jfield 'm["leader_id"]') || die "no members answer"
  poll=2
  [ "$leader" != 2 ] || poll=3
  echo "$poll" > "$state/poll_node"
  clog "measure: samplers on nodes 1-4, the members poller on node $poll (leader $leader)"
  for i in 1 2 3 4; do
    on "$i" "rm -f /opt/hearth/out/samples.csv; systemd-run --quiet --unit=learner-sampler --collect \
      /opt/hearth/sampler.sh /opt/hearth/out/samples.csv"
  done
  on "$poll" "rm -f /opt/hearth/out/members.jsonl /opt/hearth/out/events.tsv
    systemd-run --quiet --unit=learner-members --collect /opt/hearth/members-poll.sh \
      /opt/hearth/out/members.jsonl https://127.0.0.1:8443 /root/learner-token /opt/hearth/ca.crt"
  clog "measure: idle $IDLE_S s"
  guarded_sleep "$IDLE_S"
  on "$poll" "printf 'learner_start\t%s\t\n' \$(date +%s.%N) >> /opt/hearth/out/events.tsv"
  on 4 "systemctl start hearth"
  sleep 15
  on 4 "systemctl is-active --quiet hearth && grep -q 'waits to be added' /opt/hearth/out/hearth.log" \
    || die "node 4 did not start as a joining node"
  clog "measure: node 4 runs; $WARM_S s, then the $BASELINE_S s baseline"
  guarded_sleep "$((WARM_S + BASELINE_S))"
  # The token is valid 1 h from its mint: the promote's wait is what is left
  # after the add's longest wait, AFTER_S and a minute; at most 30 min.
  local minted left add_s promote_s
  minted=$(cat "$state/token_minted")
  left=$((minted + 3600 - $(on "$poll" "date +%s")))
  [ "$left" -ge 1800 ] || die "the token has $left s left; an add needs 30 min of it"
  add_s=$(($(sed -E 's/m$/*60/; s/s$//; s/h$/*3600/' <<< "$ADD_WAIT")))
  promote_s=$((left - add_s - AFTER_S - 60))
  [ "$promote_s" -le 1800 ] || promote_s=1800
  [ "$promote_s" -ge 300 ] || die "the token leaves only $promote_s s for the promote"
  phase add
  clog "measure: add node 4 (--add-wait $ADD_WAIT), then promote it (--wait ${promote_s}s)"
  on "$poll" "systemd-run --quiet --unit=learner-change --collect \
    -p StandardOutput=append:/opt/hearth/out/learner-change.log -p StandardError=append:/opt/hearth/out/learner-change.log \
    --setenv=HEARTH_TOKEN_FILE=/root/learner-token --setenv=ADD_WAIT=$ADD_WAIT \
    /opt/hearth/learner-change.sh /opt/hearth/out/events.tsv 4 $(node_priv 4):7443 ${promote_s}s $AFTER_S"
  local events="" seen="" limit=$(((add_s + promote_s + AFTER_S + 600) / 30)) n
  for n in $(seq 1 "$limit"); do
    sleep 30
    events=$(on "$poll" "cat /opt/hearth/out/events.tsv" || true)
    if grep -q '^add_done' <<< "$events" && [[ $seen != *add* ]]; then
      seen+=" add"
      clog "add returned: exit $(awk -F'\t' '$1 == "add_done" {print $3}' <<< "$events")"
    fi
    if grep -q '^promote_done' <<< "$events" && [[ $seen != *promote* ]]; then
      seen+=" promote"
      phase promote
      clog "promote returned: exit $(awk -F'\t' '$1 == "promote_done" {print $3}' <<< "$events")"
    fi
    grep -q '^end' <<< "$events" && break
    [ $((n % 2)) = 1 ] || guard
  done
  grep -q '^end' <<< "$events" || clog "the change did not end in time; collecting what there is"
  for i in 1 2 3 4; do on "$i" "systemctl stop learner-sampler" || true; done
  on "$poll" "systemctl stop learner-members; systemctl stop learner-change 2> /dev/null" || true
  mkdir -p "$results/learner"
  members_json "$poll" > "$results/learner/members-final.json" || true
  for i in 1 2 3 4; do
    on "$i" "echo \"node $i: store \$(du -sb /var/lib/hearth/data | cut -f1) bytes; snapshots: \$(ls -l /var/lib/hearth/data/raft-snapshots 2> /dev/null | awk 'NR > 1 {printf \"%s %s; \", \$5, \$9}')\"" \
      >> "$results/learner/stores.txt" || true
  done
  clog "measure done"
}

cmd_collect() {
  load_run
  phase collect
  local rdir=$results/learner i poll
  poll=$(cat "$state/poll_node")
  mkdir -p "$rdir"
  for i in 1 2 3 4; do
    mkdir -p "$rdir/node$i"
    scp_from "$(node_pub "$i")" /opt/hearth/out/samples.csv "$rdir/node$i/samples.csv" || true
    scp_from "$(node_pub "$i")" /opt/hearth/out/hearth.log "$rdir/node$i/hearth.log" || true
  done
  scp_from "$(node_pub 1)" /opt/hearth/out/seed.log "$rdir/node1/seed.log" || true
  for f in events.tsv members.jsonl learner-change.log; do
    scp_from "$(node_pub "$poll")" "/opt/hearth/out/$f" "$rdir/$f" || true
  done
  local rc=0
  python3 -I "$here/learner_rss.py" "$rdir" || rc=$?
  clog "collect done: $rdir (verdict: $(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["verdict"])' "$rdir/verdict.json" 2> /dev/null || echo none))"
  return "$rc"
}

# One down at a time: the watchdog, a guard and the exit trap may all call it.
cmd_down() {
  [ -e "$build/run-$STRESS_RUN/run.env" ] || die "no run $STRESS_RUN"
  {
    flock 9
    down_locked
  } 9> "$state/down.lock"
}
down_locked() {
  phase down
  local out=$state/down.txt id left
  "$here/cloud.sh" down 2>&1 | tee "$out" || true
  if ! grep -q 'left over (must be empty):' "$out"; then
    clog "DOWN DID NOT FINISH: the instances may still run (they end by themselves $LIFETIME_MIN min after up); run down again"
    return 1
  fi
  left=$(sed -n '/left over (must be empty):/,/snapshots kept/p' "$out" | sed '1d;$d')
  if grep -q '[^[:space:]]' <<< "$left"; then
    clog "LEFT OVER IS NOT EMPTY:"
    printf '%s\n' "$left" >&2
    return 1
  fi
  # Closed once, after the termination is confirmed: never under the bill.
  if [ ! -e "$state/ledger.closed" ]; then
    for id in $(ledger_ids); do cost end "$ledger" "$id"; done
    local bytes
    bytes=$(du -sb "$here/results/$STRESS_RUN" 2> /dev/null | cut -f1)
    cost data-out "$ledger" "${bytes:-0}"
    touch "$state/ledger.closed"
  fi
  touch "$state/down.done"
  clog "down: left over (must be empty): nothing. The total is \$$(total)"
}

# Set once `up` has made this run's state: from then on, the exit goes down.
went_up=""
watchdog=""
cmd_all() {
  local main=$$
  trap '[ -z "$watchdog" ] || kill "$watchdog" 2> /dev/null; [ -z "$went_up" ] || [ -e "$state/down.done" ] || cmd_down' EXIT
  cmd_up
  (
    while sleep 60; do
      if ! within_limits; then
        clog "watchdog: the limit is reached; going down"
        touch "$state/STOPPED"
        [ -e "$state/down.done" ] || cmd_down
        kill -TERM "$main" 2> /dev/null || true
        for p in $(pgrep -P "$main"); do
          [ "$p" = "$BASHPID" ] || kill -TERM "$p" 2> /dev/null || true
        done
        exit 0
      fi
    done
  ) &
  watchdog=$!
  cmd_install
  cmd_seed
  cmd_form
  cmd_measure
  local rc=0
  cmd_collect || rc=$?
  kill "$watchdog" 2> /dev/null || true
  watchdog=""
  cmd_down || rc=1
  return "$rc"
}

case ${1:-} in
  up) cmd_up ;;
  install) cmd_install ;;
  seed) cmd_seed ;;
  form) cmd_form ;;
  measure) cmd_measure ;;
  collect) cmd_collect ;;
  down) cmd_down ;;
  all) cmd_all ;;
  check) guard; clog "within the limits: \$$(total) of \$$STOP_USD" ;;
  cost) total ;;
  *)
    sed -n '2,48p' "$0"
    exit 2
    ;;
esac
