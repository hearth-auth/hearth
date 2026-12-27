# Hearth Jepsen tests

These tests run [Jepsen](https://jepsen.io) against a 5-node, production-mode Hearth
cluster in Docker. They check the cluster-mode promises (W1–W5, R1, V1, …) in
[`docs/dev/CONSISTENCY.md`](../docs/dev/CONSISTENCY.md) under network partitions,
`kill -9`, restarts, peer-link delay and membership changes.

The plan, the decisions and the open items are in the OpenSpec change
[`cluster-jepsen-harness`](../openspec/changes/cluster-jepsen-harness/).

> **Status:** in progress. The harness works end to end: setup, the four
> faults, heal-and-converge and result classification. The suite holds only
> the `noop` test so far; the consistency workloads (tasks 4 and 5) come next.

## Warning: privileged containers

The five node containers run with `privileged: true`. The partition and delay faults
change `iptables` and `tc` inside them, and that needs the privilege. A privileged
container can reach the host kernel. Run these tests only on your own machine or on
an ephemeral CI runner. **Never run them on a shared host.**

## What you need

- Docker with Compose v2 and BuildKit.
- About 8 GB of free memory: six containers and one JVM.
- The subnet `10.77.0.0/24` free on the host. The containers use fixed addresses
  in it, because `cluster.peer_address` must be an IP address. If it collides
  with a host network, change it in `docker/compose.yaml` and `node-ip-prefix`
  in `src/jepsen/hearth/db.clj`.
- Network access on the first run: the images, the cargo registry and the Jepsen
  libraries download once and are then cached.

## Run

From the repository root:

```bash
make jepsen                   # build, start the cluster, run every test in the suite
make jepsen TEST=noop         # one test (comma-separate several)
make jepsen TIME_LIMIT=60     # each test's fault phase in seconds (default 300)
make jepsen-down              # remove the containers and their volumes
```

`make jepsen` runs `make jepsen-binary` (build the shipped image, copy its hearth binary
to `jepsen/docker/.build/`) and `make jepsen-up` (start control and n1–n5, then
`ssh <node> true` on all five) first. It prints one line per test and exits 1 only when a
test FAILs. The format, with an illustrative xfail line:

```
PASS        noop
XFAIL G4    audit
1 pass, 0 fail, 1 xfail, 0 xpass: run PASSED
```

The suite's tests, the promise each checks and its faults are listed in
`docs/dev/CONSISTENCY.md` section 9.

Each test's expectation is in `expectations.edn`: `:pass`, or `{:xfail "G<n>"}` for a
promise that an open item in `docs/dev/CONSISTENCY.md` breaks today. An xpass (an xfail
test that found no violation) is a warning, not a failure.

`make jepsen-binary` builds the root `Dockerfile`, so the tests run the binary the
published image ships: Debian bookworm, built without `dev-endpoints`. A run refuses
a binary that serves `/admin/bootstrap`.

To run a single test with your own faults, inside the control container:

```bash
docker compose -f jepsen/docker/compose.yaml exec control bash
jepsen-run test --workload noop --nemesis partition,kill --time-limit 60
ssh n1                                  # root on node n1
```

`jepsen-run test` takes only the options you give it. A suite test can add more: the
`snapshot` test raises `cluster.read_lag_threshold_ms`. To run a suite test as the suite
does, use `jepsen-run suite --only <name>`.

The faults are `partition` (majority/minority split), `partition-leader` (isolate the
current leader), `kill` (`kill -9` a minority, then restart) and `packet` (delay on the
node-to-node links). After the last fault, every test heals the cluster and waits until all
nodes report the same `last_applied_index`; a test whose nodes never agree is invalid.

The `membership` and `replace` tests start 3 voters and keep n4 and n5 as spares, installed
but not started. Their nemesis changes the membership through the admin API: it adds a
learner (a free node starts with a Raft ID never used, an empty data directory and
`cluster.join_existing`), promotes a learner, removes a member, or replaces a voter (kills
it, starts a free node with a new ID, adds it, and puts it in the voter's place). Node nX
hosts the IDs X, X+5, X+10, …, so each ID keeps one address and a peer certificate that
names it. After the heal, the nodes that host a member run and the others stay down; the
membership checker then requires every member to report the same membership, one that the
calls in the history can produce, with no voter whose removal was acknowledged and at least
3 voters.

### In CI

`.github/workflows/jepsen.yml` runs the suite nightly and on manual dispatch (inputs: `test`,
`time_limit`). It is not a required check. A full run takes about 64 minutes on a standard
GitHub runner, with a peak of about 5 GB of memory. The artifact `jepsen-store-<run id>` holds
`jepsen-store.tar.gz` (the store, with `runner-usage.txt`) for 14 days.

```bash
gh workflow run jepsen.yml                                        # the whole suite
gh workflow run jepsen.yml -f test=staleness -f time_limit=60     # one test
```

## Layout

| Path | What it is |
|------|------------|
| `docker/` | Compose file, node image (bookworm, sshd, iptables, iproute2), control image (JDK 21, Leiningen) |
| `scripts/gen-material.sh` | Per-run secrets and certificates: KEK, master key, CA, peer and HTTPS leaves with `DNS:nX`; `--peer-leaf` issues a peer leaf for a new Raft ID |
| `scripts/gen-configs.sh` | One bundle per node for `/opt/hearth`: `hearth.yaml`, `join.yaml` (the node as a joining member), seed config, master key, TLS files |
| `scripts/seed-store.sh` | Seeds one store with an operator and mints a system-realm token into it |
| `project.clj`, `src/`, `test/` | The Jepsen project; `make jepsen-unit` runs its unit tests (`lein test`) in the control container, and the Jepsen workflow runs them before the suite |
| `expectations.edn` | `:pass` or `{:xfail "G<n>"}` for each test in the suite |

## How a node is set up

Each node runs production mode: no `--dev`, no `dev-endpoints`, TLS on HTTPS and on
the peer link, fsync on. The control node:

1. generates fresh material for the run (`gen-material.sh`, `gen-configs.sh`);
2. seeds one store on `n1`: first-boot setup, email verification, then
   `hearth admin token` (`seed-store.sh`);
3. copies that store to every node and starts all five. The lowest-ID node forms the
   cluster.

## Reading results

Each run writes to `jepsen/store/<test-name>/<timestamp>/`. `store/latest` points at
the newest run.

| File | What it holds |
|------|---------------|
| `results.edn` | The checker verdict. `:valid? true` means the history is consistent. |
| `history.txt` | Every operation: `:invoke`, then `:ok`, `:fail` or `:info`. |
| `jepsen.log` | The control node's log, including every fault and when it happened. |
| `n1/` … `n5/` | Each node's `hearth.log`, downloaded at teardown. |
| `latency-raw.png`, `rate.png` | Latency and throughput, with fault periods shaded. |

Each Hearth answer maps to one outcome (design decision 6):

| Hearth answer | Write | Read |
|---|---|---|
| `2xx` | `:ok` | `:ok` |
| `503` `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN` | `:info` | — |
| `503` `HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN` | `:info` | — |
| `503` `HEARTH_CLUSTER_UNAVAILABLE` | `:fail` | `:fail` |
| `504` (the request timed out in the server) | `:info` | `:fail` |
| Timeout, or connection broken during the request | `:info` | `:fail` |
| Connection refused (nothing sent) | `:fail` | `:fail` |
| Any other error | `:fail`, with the code in the history | `:fail` |

A membership call counts as a write. `:ok` means Hearth acknowledged the write. `:fail`
means it did not happen. `:info` means the outcome is unknown: the checkers allow the
write to have happened or not. A `:fail` write that later shows up breaks W3.

Some tests check a promise that Hearth does not keep yet. They are marked `xfail` with
a gap ID (`G1`, `G2`, …) from `docs/dev/CONSISTENCY.md`. Such a test reports `xfail`
when it finds the expected violation, and `xpass` when it does not.
