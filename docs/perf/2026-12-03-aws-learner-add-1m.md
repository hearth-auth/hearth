# Adding a learner at 1,000,000 users (AWS, 2026-12-03)

OpenSpec change `cluster-membership-changes`, task 4.4. On AWS-sized nodes: import 1,000,000
users, add a learner and promote it, and record the catch-up time and the peak RSS rise on the
leader and on the learner. The proof: neither rise exceeds 512 MiB.

**Result: PASS.** The anonymous RSS rose 28.0 MiB on the leader and 252.7 MiB on the learner. The
learner caught up 59.9 s after the add started and was a voter 60.0 s after it.

## Setup

- **Nodes:** four c7i.large (2 vCPU, 3.7 GiB, Intel Xeon Platinum 8488C), 40 GB gp3 each, in
  one availability zone (us-east-1a), and a c7i.xlarge that ran the import. Ubuntu 24.04, kernel
  7.0.0-1018-aws. chrony put every clock within 0.1 ms of NTP.
- **Binary:** the v4.18.0 release asset `hearth-linux-amd64`, sha256
  `dd28489759740f8172db0f1cda9d6fbeacbf5191a0afb17155996a02de4aca86`. Each node downloaded it
  and checked it against this pinned value and the release's `SHA256SUMS`. The config came from
  `loadtest/live/gen-config.sh` (production mode, no `dev-endpoints`; `POST /admin/bootstrap`
  answered `404`), plus a `cluster:` section from `loadtest/live/gen-cluster.sh`.
- **The store:** node 1 ran alone, without a `cluster:` section. It got the operator account
  (`jepsen/scripts/seed-store.sh`) and 1,000,000 users through `POST /admin/users/import` from
  the generator (the #647 method). The import took 67.6 s (14,788 users/s, 0 failed). The store
  settled 50 s later; then node 1 stopped. It held 2.0 GB. A system-realm token was minted from
  that store. The store was then copied to nodes 2 and 3, before any node held `raft.db`.
- **The cluster:** nodes 1-3 started as the three voters; node 1 led. Node 4 started on an empty
  data directory with `cluster.join_existing`. Before the add, the cluster idled 300 s, node 4
  ran 120 s, and a 60 s baseline was sampled.
- **The change:** run on node 2, a follower, which forwards it to the leader:
  `hearth cluster members add --node-id 4 --add-wait 15m`, then
  `hearth cluster members promote --node-id 4 --wait 1769s`. Sampling continued 300 s after the
  promote.
- **Sampling:** `loadtest/live/sampler.sh` read each node's `/proc/<pid>/status` once a second.
  `remote/members-poll.sh` read `GET /admin/cluster/members` once a second.
  `loadtest/live/learner_rss.py` judged the samples. Its docstring has the method; its tests are
  in `test_learner_rss.py`.

## Timeline (seconds from the add)

| Step | s |
|---|---:|
| The leader starts a snapshot (its log was never purged) | 0.0 |
| Snapshot built on the leader (14,020,069 rows; the file is 414 MB) | 12.9 |
| The add returns `0` | 15.0 |
| Snapshot installed on the learner (14,020,069 rows) | 58.9 |
| Caught up (lag ≤ 100 entries on two polls in a row) | 59.9 |
| The promote returns `0`; node 4 is a voter | 60.0 |

The add's first attempt answered `503` `HEARTH_CLUSTER_UNAVAILABLE` while the leader built the
snapshot. The CLI sent it again 5 s later, and the add succeeded. `docs/guides/clustering.md`
describes this. The snapshot was sent and installed in the 43.9 s between the add's return and
the install.

## Memory

Peak minus the median of the 60 s before the add, over the 360 s from the add to the end of
sampling. RssAnon is the judged value, as in [snapshot-memory.md](snapshot-memory.md) (task
0.2). The other columns are for information. MiB.

| Node | Role | RssAnon baseline | RssAnon peak | **RssAnon rise** | retained | VmRSS rise | RssFile rise | lowest MemAvailable |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | leader | 172.9 | 200.9 | **28.0** | 0.4 | 1,805.3 | 1,777.4 | 3,126.9 |
| 2 | voter | 14.0 | 14.6 | 0.6 | 0.3 | 0.9 | 0.3 | 3,258.8 |
| 3 | voter | 13.6 | 14.0 | 0.3 | 0.1 | 0.3 | 0.0 | 3,284.1 |
| 4 | learner | 5.3 | 258.0 | **252.7** | 47.6 | 471.2 | 311.3 | 3,030.1 |

"Retained" is the median of the last 60 s minus the baseline.

- **The leader** peaked 18 s after the add, while it sent the snapshot. Its VmRSS rose
  1,805 MiB, and 1,777 MiB of that is file-backed (`RssFile`): pages of the store's
  memory-mapped SST files, which the snapshot build read. The kernel can reclaim these pages;
  they are not heap. The task 0.2 bench saw the same on its build (VmRSS +2,025 MiB). The anonymous
  rise was 28.0 MiB, and 0.4 MiB was left at the end.
- **The learner** rose from 5.3 MiB during the install. It peaked at 258.0 MiB 39 s after the
  add and was back to 53 MiB 90 s after it, where it stayed: the node now holds a 2.2 GB store.
  Even counted with its file pages, its VmRSS rise (471 MiB) is under 512 MiB. Its anonymous
  peak is higher than the 51.9 MiB install of the task 0.2 bench. The bench restores one
  snapshot into a bare state machine; here the install ran in the server on 2 vCPUs, with the
  Raft log and the storage engine's background work. This run does not split the 252.7 MiB
  between them.
- **Followers 2 and 3** did not change.
- No node came close to running out of memory: the lowest `MemAvailable` on any node was
  3,030 MiB of 3,812 MiB.

## Cost and clean-up

The round took 23 minutes (9:37 to 10:00 PM EST), under a $2.00 stop. The total was $0.22 for
5 instances, their volumes and IPv4 addresses, and the data fetched. `cloud.sh down` terminated
the instances and deleted the security group and the key pair. Its "left over (must be empty)"
list was empty.

## How to run it again

After `loadtest/live/aws-iam.sh up`:

```text
AWS_PROFILE=hearth-stress STRESS_RUN=<new id> \
  scripts/run-detached.sh run learner -- loadtest/live/cluster-learner.sh all
```

The driver's header lists its phases and its settings. `loadtest/live/README.md`, "Cluster
learner round", has the method. The results go to `loadtest/live/results/<id>/learner/`
(git-ignored: it holds addresses). Tooling revision of this run: `789f94d2`.
