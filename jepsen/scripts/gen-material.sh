#!/usr/bin/env bash
# Generates the key material for one harness run (design decision 4):
#
#   <out>/kek            security.key_encryption_key, the same on every node
#   <out>/master_key     HEARTH_MASTER_KEY, the same on every node
#   <out>/ca.crt         CA for peer mTLS and HTTPS (ca.key stays next to it)
#   <out>/<node>-peer.{crt,key}    peer mTLS leaf
#   <out>/<node>-https.{crt,key}   HTTPS leaf
#
# Each leaf carries subjectAltName=DNS:<node>; rustls ignores the CN. Set
# EXTRA_SAN to add entries to every leaf, e.g. EXTRA_SAN=DNS:localhost,IP:127.0.0.1
# when the nodes run on one host. Set NODE_IP_PREFIX (e.g. 10.77.0) to add
# IP:<prefix>.<10+id> to node n<id>'s leaves: peers dial each other by IP.
# Node n<id>'s peer leaf also names its Raft node ID, URI:urn:hearth:node:<id>:
# peers refuse a certificate that names another node.
#
# Usage: gen-material.sh <out-dir> <node>...
#        gen-material.sh --peer-leaf <out-dir> <node> <id>
#
# The second form issues, from the CA in an existing <out-dir>, a peer leaf
# for node <node> under another Raft node ID: <out>/<node>-peer-<id>.{crt,key}.
# The membership tests start a node with a new ID on the same address.
set -euo pipefail

usage() {
  echo "usage: $0 <out-dir> <node>... | $0 --peer-leaf <out-dir> <node> <id>" >&2
  exit 2
}

peer_leaf_id=
if [ "${1:-}" = --peer-leaf ]; then
  [ "$#" -eq 4 ] || usage
  peer_leaf_id=$4
  case "$peer_leaf_id" in
    '' | *[!0-9]*) usage ;;
  esac
  set -- "$2" "$3"
fi
[ "$#" -ge 2 ] || usage
out=$1
shift

# The SAN of node $1's leaves: its name, and its address with NODE_IP_PREFIX.
node_san() {
  local node=$1 san
  case "${node#n}" in
    '' | *[!0-9]*)
      echo "$0: node name '$node' is not n<id>" >&2
      exit 2
      ;;
  esac
  san="DNS:$node"
  if [ -n "${NODE_IP_PREFIX:-}" ]; then
    san+=",IP:$NODE_IP_PREFIX.$((10 + ${node#n}))"
  fi
  echo "$san${EXTRA_SAN:+,$EXTRA_SAN}"
}

leaf() {
  local name=$1 cn=$2 san=$3
  openssl req -new -nodes -subj "/CN=$cn" \
    -keyout "$out/$name.key" -out "$out/$name.csr" 2> /dev/null
  openssl x509 -req -days 30 \
    -extfile <(printf '%s\n' "subjectAltName=$san" "basicConstraints=critical,CA:FALSE" \
      "keyUsage=critical,digitalSignature,keyEncipherment" \
      "extendedKeyUsage=serverAuth,clientAuth" \
      "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid") \
    -CA "$out/ca.crt" -CAkey "$out/ca.key" -CAcreateserial \
    -in "$out/$name.csr" -out "$out/$name.crt" 2> /dev/null
  rm "$out/$name.csr"
}

if [ -n "$peer_leaf_id" ]; then
  umask 077
  node=$1
  san=$(node_san "$node")
  leaf "$node-peer-$peer_leaf_id" "hearth-peer-$node-$peer_leaf_id" \
    "$san,URI:urn:hearth:node:$peer_leaf_id"
  chmod 0644 "$out/$node-peer-$peer_leaf_id.crt"
  exit 0
fi

# A fresh directory per run: material from an earlier run must never mix in.
mkdir "$out"
umask 077

openssl rand -hex 32 > "$out/kek"
openssl rand -hex 32 > "$out/master_key"

# Full X.509 extensions: strict verifiers (Python 3.13+, for one) refuse a CA
# without keyUsage and a leaf without authorityKeyIdentifier.
openssl req -new -x509 -days 30 -nodes -subj "/CN=hearth-jepsen-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -keyout "$out/ca.key" -out "$out/ca.crt" 2> /dev/null

for node in "$@"; do
  san=$(node_san "$node")
  leaf "$node-peer" "hearth-peer-$node" "$san,URI:urn:hearth:node:${node#n}"
  leaf "$node-https" "hearth-https-$node" "$san"
done

# The certificates are public; only the keys stay 0600.
chmod 0644 "$out"/*.crt
