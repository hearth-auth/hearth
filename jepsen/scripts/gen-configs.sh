#!/usr/bin/env bash
# Writes one upload-ready bundle per node from the material gen-material.sh
# made (task 1.3). The Jepsen `db` setup copies <material>/nodes/<node>/ to
# $HEARTH_ROOT on that node:
#
#   hearth.yaml          production-mode cluster config for the node
#   join.yaml            the same node as a new member: cluster.join_existing,
#                        no peers (cluster-membership-changes decision 4). The
#                        membership tests start a node from it, with a new ID
#   seed.yaml            single-node config that seeds the shared store
#                        (decision 5); only in the first node's bundle
#   master_key           HEARTH_MASTER_KEY for `hearth serve` (0600)
#   tls/ca.crt           CA for peer mTLS and HTTPS
#   tls/peer.{crt,key}   peer mTLS leaf, SAN DNS:<node> (and the node's IP)
#   tls/https.{crt,key}  HTTPS leaf, SAN DNS:<node> (and the node's IP)
#
# Every node listens on the same ports: HTTPS on 8443 (the HTTP->HTTPS
# redirect on 8442) and peer gRPC on 7443. Clients reach a node by its name,
# so its name is in security.allowed_hosts. Peers reach it by its IP address,
# <prefix>.<10+id>: hearth's peer server binds cluster.peer_address, which must
# be an IP address, and gen-material.sh puts the IP in each leaf.
#
# Usage: gen-configs.sh <material-dir> <node>...
# Env:   VOTERS          the nodes that form the cluster, space-separated
#                        (default: every node). Each names the other voters in
#                        cluster.peers. Every other node is a spare: its
#                        hearth.yaml is its join.yaml
#        HEARTH_ROOT     install directory on the nodes (default /opt/hearth)
#        ISSUER          oidc.issuer (default https://hearth.jepsen.test)
#        NODE_IP_PREFIX  first three octets of the node addresses (default 10.77.0)
#        READ_LAG_THRESHOLD_MS  cluster.read_lag_threshold_ms (default: omitted,
#                        so the server's own default applies)
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <material-dir> <node>..." >&2
  exit 2
fi
material=$1
shift
nodes=("$@")
read -r -a voters <<< "${VOTERS:-${nodes[*]}}"
root=${HEARTH_ROOT:-/opt/hearth}
issuer=${ISSUER:-https://hearth.jepsen.test}
https_port=8443
peer_port=7443
ip_prefix=${NODE_IP_PREFIX:-10.77.0}
harness_redirect_uri=https://harness.jepsen.test/callback
peer_addr() { echo "$ip_prefix.$((10 + ${1#n})):$peer_port"; }

kek=$(cat "$material/kek")
issuer_host=${issuer#https://}
issuer_host=${issuer_host%%/*}
allowed_hosts="\"$issuer_host\""
for node in "${nodes[@]}"; do
  allowed_hosts+=", \"$node\""
done

# The part every config shares. $1 is the node, $2 the data directory.
common() {
  cat << EOF
oidc:
  issuer: "$issuer"
server:
  bind_address: "0.0.0.0"
  port: $https_port
  tls_cert_path: "$root/tls/https.crt"
  tls_key_path: "$root/tls/https.key"
security:
  key_encryption_key: "$kek"
  # Clients reach each node by its own name, not the issuer's host.
  allowed_hosts: [$allowed_hosts]
  # Every client runs in the control container, so every request comes from
  # one IP address and one realm admin. The defaults (100 admin requests a
  # minute, 100 requests a second per IP) would throttle the workloads.
  rate_limiting:
    admin_per_minute: 100000
    token_per_minute: 100000
  request_shaper:
    ip_rps: 10000
storage:
  data_dir: "$2"
email:
  transport: log
  allow_log_transport_in_production: true
onboarding:
  base_url: "https://$1:$https_port"
realms:
  # The workloads' realm. Its admin (created by seed-store.sh through the
  # console) signs in with a password through the hosted login form, so this
  # realm does not require MFA.
  jepsen:
    auth:
      mfa_required: false
    applications:
      # Public client for authorization code + PKCE. The redirect URI is never
      # fetched: the client reads the code from the Location header.
      harness:
        name: "Jepsen harness"
        redirect_uris: ["$harness_redirect_uri"]
        grant_types: [authorization_code, refresh_token]
        require_consent: false
EOF
}

# The cluster block of node $1's config. With $2 = voter it names the other
# voters in peers; with $2 = join it joins a running cluster instead: it never
# initialises one and learns the members from the leader.
cluster_block() {
  echo "cluster:"
  echo "  node_id: ${1#n}"
  echo "  experimental_opt_in: true"
  echo "  peer_address: \"$(peer_addr "$1")\""
  if [ "$2" = voter ]; then
    echo "  peers:"
    for peer in "${voters[@]}"; do
      [ "$peer" = "$1" ] && continue
      echo "    - id: ${peer#n}"
      echo "      address: \"$(peer_addr "$peer")\""
    done
  else
    echo "  join_existing: true"
  fi
  echo "  tls_cert_path: \"$root/tls/peer.crt\""
  echo "  tls_key_path: \"$root/tls/peer.key\""
  echo "  tls_ca_cert_path: \"$root/tls/ca.crt\""
  if [ -n "${READ_LAG_THRESHOLD_MS:-}" ]; then
    echo "  read_lag_threshold_ms: $READ_LAG_THRESHOLD_MS"
  fi
}

is_voter() {
  local voter
  for voter in "${voters[@]}"; do
    [ "$voter" = "$1" ] && return 0
  done
  return 1
}

umask 077
for node in "${nodes[@]}"; do
  if ! [[ $node =~ ^n[0-9]+$ ]]; then
    echo "$0: node names must be n<id>, got '$node'" >&2
    exit 2
  fi
  bundle=$material/nodes/$node
  mkdir -p "$bundle/tls"
  cp "$material/ca.crt" "$bundle/tls/ca.crt"
  for leaf in peer https; do
    cp "$material/$node-$leaf.crt" "$bundle/tls/$leaf.crt"
    cp "$material/$node-$leaf.key" "$bundle/tls/$leaf.key"
  done
  cp "$material/master_key" "$bundle/master_key"
  chmod 0644 "$bundle"/tls/*.crt

  {
    common "$node" "$root/data"
    cluster_block "$node" join
  } > "$bundle/join.yaml"
  if is_voter "$node"; then
    {
      common "$node" "$root/data"
      cluster_block "$node" voter
    } > "$bundle/hearth.yaml"
  else
    cp "$bundle/join.yaml" "$bundle/hearth.yaml"
  fi
done

common "${nodes[0]}" "$root/seed" > "$material/nodes/${nodes[0]}/seed.yaml"
