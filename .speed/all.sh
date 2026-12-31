#!/bin/bash
# before (main) and after (this branch) on one machine; server on CPUs 0,1, load on CPUs 2,3
set -u
R=$PWD; W=$RUNNER_TEMP; export PROTOC=$(command -v protoc) CARGO_INCREMENTAL=0 RUST_LOG=error NO_PROXY='*'
nproc; lscpu | grep 'Model name'; free -h | head -2
gcc -O2 -shared -fPIC -o /tmp/slowdisk.so .speed/server/slowdisk.c -ldl -lpthread
(cd .speed/server/gen && CARGO_TARGET_DIR=$W/gen cargo build -q --release); export GEN=$W/gen/release/gen
git worktree add -q $W/base "$(cat .speed/base)"
cp .speed/introspect/i911_fill.rs examples/
cp examples/write_stall.rs examples/i911_fill.rs $W/base/examples/
for v in base new; do
  d=$R; [ $v = base ] && d=$W/base
  (cd $d && CARGO_TARGET_DIR=$W/t cargo build -q --release --features dev-endpoints --bin hearth --example write_stall --example i911_fill) || exit 1
  cp $W/t/release/hearth $W/hearth-$v; cp $W/t/release/examples/write_stall $W/stall-$v; cp $W/t/release/examples/i911_fill $W/fill
done
echo "## storage alone"
for n in 1 2; do for r in 1300 2000 3200; do for l in 32 128; do for v in base new; do
  WAL_MIB=16 RATE=$r SECS=18 ROW_BYTES=1500 MAX_WRITES_IN_FLIGHT=$l $W/stall-$v > $W/o; echo "$v $(head -1 $W/o)"; done; done; done; done
echo "## whole server, slowed disk"
for n in 1 2; do for r in 500 1000 1500; do for l in 32 128; do for v in base new; do bash .speed/server/run.sh $W/hearth-$v $l $r 15; done; done; done; done
echo "## introspect, 10 million deleted rows"
export I911_USERS=1000000 I911_DATA=$W/store; cd $W
C=$R/.speed/introspect
env -u RUST_LOG $W/hearth-base serve --dev --config $C/c.yaml > seed.log 2>&1 & P=$!
for i in $(seq 400); do sleep 2; a=$(sed 's/\x1b\[[0-9;]*m//g' seed.log | grep "applied search index" | sed 's/.*applied=//' | awk '{s+=$1} END{print s+0}'); [ $a -ge $I911_USERS ] && break; done
echo "$a users in the search index"; sleep 3; kill $P; wait $P
$W/fill $W/store largest 10000000; du -sh $W/store
for n in 1 2; do for v in base new; do
  rm -rf $W/work; cp -a $W/store $W/work; export I911_DATA=$W/work
  taskset -c 0,1 $W/hearth-$v serve --dev --config $C/c.yaml > log 2>&1 & P=$!; t0=$(date +%s)
  until curl -sf --noproxy '*' localhost:8911/health > /dev/null; do sleep .2; done
  python3 $C/up.py http://127.0.0.1:8911 r.json > /dev/null
  while [ $(( $(date +%s) - t0 )) -lt 20 ]; do sleep .2; done
  taskset -c 2,3 $GEN 127.0.0.1:8911 r.json ${INTROSPECT_RATE:-5000} 60 1000 2>/dev/null | sed "s|^|$v introspect: |"
  curl -s --noproxy '*' localhost:8911/metrics | grep -E 'operation_duration_seconds_(sum|count).*visit_keys'
  kill $P; wait $P; done; done
