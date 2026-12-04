#!/usr/bin/env bash
# Tests for gen-cluster.sh (the learner round of cluster-membership-changes 4.4).
#
#   case 1  four nodes: nodes 1-3 are voters whose peers are the other two
#           voters, node 4 joins (join_existing, no peers); each binds its own
#           address on 7443; each config is the base config plus its block
#   case 2  gen-material.sh gets n1..n4 and all four addresses in EXTRA_SAN,
#           and each node gets its own peer leaf and the CA
#   case 3  refused: not four addresses, a bad or repeated address, a base
#           config with a cluster: section, an existing out dir
#
# A fake gen-material.sh (written below) records its environment and
# arguments and writes placeholder files; no key is made.
#
# Usage: bash loadtest/live/test_gen_cluster.sh
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

failures=0
fail() {
  echo "FAIL: $*"
  failures=$((failures + 1))
}
pass() { echo "ok: $*"; }

cat > "$tmp/gen-material.sh" << 'EOF'
#!/usr/bin/env bash
out=$1
shift
mkdir "$out"
printf 'EXTRA_SAN=%s\nNODES=%s\n' "${EXTRA_SAN:-}" "$*" > "$out/called"
echo ca > "$out/ca.crt"
for node in "$@"; do
  echo "$node crt" > "$out/$node-peer.crt"
  echo "$node key" > "$out/$node-peer.key"
done
EOF
chmod +x "$tmp/gen-material.sh"

printf 'oidc:\n  issuer: "https://hearth.stress.test:8443"\nstorage:\n  data_dir: "/var/lib/hearth/data"\n' \
  > "$tmp/base.yaml"
ips=(10.0.1.11 10.0.1.12 10.0.2.13 10.0.3.14)

gen() { GEN_MATERIAL=$tmp/gen-material.sh bash "$here/gen-cluster.sh" "$@"; }

# case 1
if gen "$tmp/c1" "$tmp/base.yaml" "${ips[@]}" > "$tmp/c1.out" 2>&1; then
  pass "four addresses accepted"
else
  fail "gen-cluster.sh failed: $(cat "$tmp/c1.out")"
fi
want1='cluster:
  node_id: 1
  experimental_opt_in: true
  peer_address: "10.0.1.11:7443"
  peers:
    - id: 2
      address: "10.0.1.12:7443"
    - id: 3
      address: "10.0.2.13:7443"
  tls_cert_path: "/opt/hearth/peer/peer.crt"
  tls_key_path: "/opt/hearth/peer/peer.key"
  tls_ca_cert_path: "/opt/hearth/peer/ca.crt"'
want3='cluster:
  node_id: 3
  experimental_opt_in: true
  peer_address: "10.0.2.13:7443"
  peers:
    - id: 1
      address: "10.0.1.11:7443"
    - id: 2
      address: "10.0.1.12:7443"
  tls_cert_path: "/opt/hearth/peer/peer.crt"
  tls_key_path: "/opt/hearth/peer/peer.key"
  tls_ca_cert_path: "/opt/hearth/peer/ca.crt"'
want4='cluster:
  node_id: 4
  experimental_opt_in: true
  peer_address: "10.0.3.14:7443"
  join_existing: true
  tls_cert_path: "/opt/hearth/peer/peer.crt"
  tls_key_path: "/opt/hearth/peer/peer.key"
  tls_ca_cert_path: "/opt/hearth/peer/ca.crt"'
block() { sed -n '/^cluster:/,$p' "$tmp/c1/node$1/hearth.yaml"; }
[ "$(block 1)" = "$want1" ] && pass "node 1: voter, peers 2 and 3" || fail "node 1 block:
$(block 1)"
[ "$(block 3)" = "$want3" ] && pass "node 3: voter, peers 1 and 2" || fail "node 3 block:
$(block 3)"
[ "$(block 4)" = "$want4" ] && pass "node 4: join_existing, no peers" || fail "node 4 block:
$(block 4)"
grep -A3 '^  peers:' "$tmp/c1/node2/hearth.yaml" | grep -q 'id: 2' \
  && fail "node 2 names itself in peers" || pass "node 2 does not name itself"
for id in 1 2 3 4; do
  head -n 4 "$tmp/c1/node$id/hearth.yaml" | cmp -s - "$tmp/base.yaml" \
    || fail "node $id config does not start with the base config"
  [ "$(grep -c '^cluster:' "$tmp/c1/node$id/hearth.yaml")" = 1 ] \
    || fail "node $id config has not exactly one cluster: section"
done
pass "each config is the base config plus one cluster: section"
[ "$(stat -c %a "$tmp/c1")" = 700 ] && pass "out dir is 0700" || fail "out dir mode $(stat -c %a "$tmp/c1")"

# case 2
grep -qx 'EXTRA_SAN=IP:10.0.1.11,IP:10.0.1.12,IP:10.0.2.13,IP:10.0.3.14' "$tmp/c1/material/called" \
  && pass "every leaf names the four addresses" || fail "gen-material env: $(cat "$tmp/c1/material/called")"
grep -qx 'NODES=n1 n2 n3 n4' "$tmp/c1/material/called" \
  && pass "gen-material.sh makes n1..n4" || fail "gen-material nodes: $(cat "$tmp/c1/material/called")"
ok=1
for id in 1 2 3 4; do
  [ "$(cat "$tmp/c1/node$id/peer/peer.crt")" = "n$id crt" ] || ok=0
  [ "$(cat "$tmp/c1/node$id/peer/peer.key")" = "n$id key" ] || ok=0
  [ "$(cat "$tmp/c1/node$id/peer/ca.crt")" = ca ] || ok=0
done
[ "$ok" = 1 ] && pass "each node gets its own peer leaf and the CA" || fail "peer files mixed up"

# case 3
refused() {
  local what=$1
  shift
  rm -rf "$tmp/bad"
  if gen "$tmp/bad" "$@" > "$tmp/bad.out" 2>&1; then
    fail "$what: accepted"
  elif [ -e "$tmp/bad/material" ]; then
    fail "$what: refused, but only after gen-material.sh ran"
  else
    pass "$what: refused"
  fi
}
refused "three addresses" "$tmp/base.yaml" 10.0.1.11 10.0.1.12 10.0.2.13
refused "five addresses" "$tmp/base.yaml" "${ips[@]}" 10.0.4.15
refused "an octet over 255" "$tmp/base.yaml" 10.0.1.11 10.0.1.12 10.0.2.256 10.0.3.14
refused "a host name" "$tmp/base.yaml" 10.0.1.11 10.0.1.12 node3 10.0.3.14
refused "a repeated address" "$tmp/base.yaml" 10.0.1.11 10.0.1.12 10.0.1.11 10.0.3.14
{ cat "$tmp/base.yaml"; printf 'cluster:\n  node_id: 1\n'; } > "$tmp/clustered.yaml"
refused "a base config with a cluster: section" "$tmp/clustered.yaml" "${ips[@]}"
refused "a missing base config" "$tmp/none.yaml" "${ips[@]}"
if gen "$tmp/c1" "$tmp/base.yaml" "${ips[@]}" > "$tmp/again.out" 2>&1; then
  fail "an existing out dir was overwritten"
else
  pass "an existing out dir is refused"
fi

if [ "$failures" -gt 0 ]; then
  echo "$failures failed"
  exit 1
fi
echo "all passed"
