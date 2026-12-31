#!/bin/bash
# run.sh binary limit rate secs: server on CPUs 0,1 with the slow disk; generator on CPUs 2,3
H=$(cd $(dirname $0); pwd); export WS_DATA=$(mktemp -d) WS_LIMIT=$2
cd $WS_DATA; LD_PRELOAD=/tmp/slowdisk.so RUST_LOG=error taskset -c 0,1 $1 serve --dev --config $H/c.yaml > log 2>&1 & P=$!
until curl -sf --noproxy '*' localhost:8912/health > /dev/null; do sleep .1; kill -0 $P || { cat $WS_DATA/log; exit 1; }; done
python3 $H/up.py http://127.0.0.1:8912 $WS_DATA/r.json
taskset -c 2,3 $GEN 127.0.0.1:8912 $WS_DATA/r.json $3 $4 1000 2>$H/gen.err | sed "s|^|$(basename $1) limit $2: |"
curl -s --noproxy '*' localhost:8912/metrics | grep -E '^hearth_storage_writes_shed_total|wal_(fsync|rotat).*(count|total)|^hearth_storage_flush.*total' | tr '\n' ' '; echo " threads $(grep Threads /proc/$P/status | tr -dc 0-9) log $(stat -c %s $WS_DATA/data/hearth.wal 2>/dev/null)"
kill $P; wait $P 2>/dev/null; rm -rf $WS_DATA
