#!/usr/bin/env bash
# Turns a gen-config.sh bundle into the configs of a four-node cluster for the
# learner round (cluster-learner.sh, cluster-membership-changes task 4.4):
# nodes 1-3 are the voters, node 4 a new node that waits to be added
# (cluster.join_existing).
#
# Usage: gen-cluster.sh <out-dir> <hearth.yaml> <ip1> <ip2> <ip3> <ip4>
#   out-dir      must not exist; it receives the configs (mode 0700)
#   hearth.yaml  the bundle's single-node config (gen-config.sh server/hearth.yaml);
#                it must have no cluster: section. Each node's config is this
#                file plus its cluster: section, so every node has the same
#                issuer, realms, keys and limits as the store it starts from
#   ip1..ip4     the nodes' private addresses. A node binds <ip>:7443 for the
#                peer RPCs (cluster.peer_address must be an IP address), and the
#                others dial it there
#
# Layout of <out-dir>:
#   material/               jepsen/scripts/gen-material.sh's output: the peer CA
#                           and each node's peer leaf (n<i>-peer.{crt,key}); its
#                           kek and master_key are not used (hearth.env has the
#                           bundle's)
#   node<i>/hearth.yaml     node i's config
#   node<i>/peer/{ca.crt,peer.crt,peer.key}
#                           copied to /opt/hearth/peer/ on node i
#
# Each peer leaf names its node (URI:urn:hearth:node:<i>, which peers check)
# and all four addresses: a node's address is known only once the instance
# runs, and gen-material.sh puts EXTRA_SAN into every leaf. A leaf therefore
# passes the address check of any node, but never the node ID check.
#
# Environment: GEN_MATERIAL, the gen-material.sh to run (tests replace it).
set -euo pipefail

usage="usage: gen-cluster.sh <out-dir> <hearth.yaml> <ip1> <ip2> <ip3> <ip4>"
die() {
  echo "gen-cluster: $*" >&2
  exit 2
}
[ "$#" -eq 6 ] || die "$usage"
out=$1
base=$2
shift 2
ips=("$@")
here=$(cd "$(dirname "$0")" && pwd)
gen_material=${GEN_MATERIAL:-$here/../../jepsen/scripts/gen-material.sh}
peer_port=7443
root=/opt/hearth

[ ! -e "$out" ] || die "$out exists; refusing to overwrite"
[ -f "$base" ] || die "no config $base"
if grep -q '^cluster:' "$base"; then
  die "$base has a cluster: section already"
fi
for ip in "${ips[@]}"; do
  [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] \
    || die "'$ip' is not an IPv4 address"
  for octet in "${BASH_REMATCH[@]:1}"; do
    [ "$((10#$octet))" -le 255 ] || die "'$ip' is not an IPv4 address"
  done
done
[ "$(printf '%s\n' "${ips[@]}" | sort -u | wc -l)" -eq 4 ] || die "the four addresses must differ"

umask 077
mkdir -p "$out"
san=$(printf 'IP:%s,' "${ips[@]}")
EXTRA_SAN=${san%,} "$gen_material" "$out/material" n1 n2 n3 n4 > /dev/null

# The cluster: section of node $1 (1-based). Nodes 1-3 name the other voters
# in peers; node 4 joins: no peers, join_existing.
cluster_block() {
  local id=$1 peer
  echo "cluster:"
  echo "  node_id: $id"
  echo "  experimental_opt_in: true"
  echo "  peer_address: \"${ips[id - 1]}:$peer_port\""
  if [ "$id" -le 3 ]; then
    echo "  peers:"
    for peer in 1 2 3; do
      [ "$peer" = "$id" ] && continue
      echo "    - id: $peer"
      echo "      address: \"${ips[peer - 1]}:$peer_port\""
    done
  else
    echo "  join_existing: true"
  fi
  echo "  tls_cert_path: \"$root/peer/peer.crt\""
  echo "  tls_key_path: \"$root/peer/peer.key\""
  echo "  tls_ca_cert_path: \"$root/peer/ca.crt\""
}

for id in 1 2 3 4; do
  mkdir -p "$out/node$id/peer"
  {
    cat "$base"
    echo
    echo "# Cluster learner round (gen-cluster.sh): node $id of 4."
    cluster_block "$id"
  } > "$out/node$id/hearth.yaml"
  cp "$out/material/ca.crt" "$out/node$id/peer/ca.crt"
  cp "$out/material/n$id-peer.crt" "$out/node$id/peer/peer.crt"
  cp "$out/material/n$id-peer.key" "$out/node$id/peer/peer.key"
done
