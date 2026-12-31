# Clustering Guide

> **⚠ EXPERIMENTAL — multi-node is NOT supported for production.** Single-node is the only
> supported deployment. **Do not** use a multi-node cluster:
>
> - for **load-balanced traffic** — writes and logins on a follower now succeed (they are forwarded to the leader, [H-3](#h-3--writes-to-a-follower-forwarded-to-the-leader-fixed)), but a follower's caches are only partly invalidated ([C-5](#c-5--follower-cache-invalidation-is-partial-was-followers-never-invalidate)) and per-node state (below) differs between nodes;
> - as **HA failover** — per-node state (below) does not survive a node switch.
>
> A cold cluster *does* start as of task 26.46 ([G-1](#g-1--a-cold-cluster-could-not-be-bootstrapped-fixed), fixed). Starting is not the same as being fit for production: the defects below still apply to a running cluster. (An earlier revision of this banner said a cluster could not start at all; that described the pre-fix state.)

Hearth includes a partial Raft consensus implementation (`src/cluster/` via `openraft`). The clustering code path exists, but several components are unimplemented or incomplete. This guide documents the current state so operators can make informed decisions.

**Single-node mode is the default and only production-supported configuration.** Omit the `cluster:` YAML section entirely. There is zero overhead — no extra port, no Raft log, no election timers.

**Limits that each node counts for itself**: requests per address and per realm, wrong passwords,
sign-in links, reset mails and registrations, and the number of password checks at the same time.
A cluster of N nodes allows up to N times each limit: with three nodes and a limit of 5 wrong
passwords, up to 15 before every node refuses. The lock after 5 wrong second-factor codes is one
count for all nodes. The secret that signs the browser cookies and the DPoP nonce secret are the
same on every node: the first node that starts makes them and they are replicated. Peer mTLS accepts a
certificate issued by the cluster CA only when it names the node ID its RPCs claim (URI SAN
`urn:hearth:node:<id>`, see [Generating Certificates](#generating-certificates)).

---

## Known Defects in Experimental Cluster Mode

### G-1 — A cold cluster could not be bootstrapped (FIXED)

`serve` builds the identity engine over the cluster storage adapter, and that
constructor **writes** on a cold `data_dir` — the KEK-enrolment marker, the
global signing key and the system-realm row. In cluster mode each is a Raft
proposal, and a cluster that has not been bootstrapped has no leader, so the
first one returned `NotLeader` and start-up was fatal on every node:

```text
ERROR hearth: error: storage error: storage I/O error:
              raft: not the leader; redirect to unknown
```

The consequence was that the Bootstrap Sequence could not be performed at all:
step 1 (start all nodes) never completed, so step 3 (POST
`/admin/cluster/bootstrap`) was unreachable — including on the designated
bootstrap node. Verified on three nodes on 2026-09-21; the transcript is in
[`reports/cluster-ga-readiness-2026-09-21.md`](https://github.com/hearth-auth/hearth/blob/4d9dda1f5b514891e90dadeffb03d1a026af4e51/reports/cluster-ga-readiness-2026-09-21.md).

**Fixed in two halves** (task 26.46), both covered by
`tests/cluster_three_node_control_coherence.rs::a_cold_three_node_cluster_starts_every_node_without_a_manual_bootstrap`:

* **Self-initialisation.** The node with the **lowest node ID** in the
  membership its own `cluster.peers` names initialises Raft at start-up, so a
  leader is elected without an HTTP call. The other nodes stay pristine and
  adopt the membership from the first `AppendEntries` they receive. Nothing new
  is trusted — the membership, peer addresses and mTLS material all come from
  that node's own `hearth.yaml`.
* **A start-up write window.** Before building the identity engine, a node
  waits until either it is the leader (its writes will land) or the
  system-realm row has replicated to it (the leader finished the write set, so
  there is nothing left to write). If neither happens within 120 s, start-up
  fails with a message naming the likely causes.

**Operational consequences.**

* A cold cluster forms on its own. `POST /admin/cluster/bootstrap` answers
  `409` on an already-initialised cluster.
* **Start the lowest-ID node.** A node opens its HTTP port only after the
  start-up write window. The window ends when the node can write, or at once
  when its store already holds the system realm.
  * On an **empty** data directory only a leader ends the window. So no node
    serves HTTP, and `POST /admin/cluster/bootstrap` is out of reach, until a
    leader exists. If the lowest-ID node never starts, the other nodes wait out
    the 120 s window and exit.
  * The lowest-ID node forms the cluster only after every peer in `cluster.peers`
    has answered, so start all nodes within the 120 s window. Its log names each
    node that has not answered. After 120 s without a cluster, an empty node ends
    with an error; when its supervisor starts it again, it asks again. If a
    machine stays away, remove it from `cluster.peers` on every node before the
    first start.
  * On a seeded or restored store the window ends at once. The nodes serve HTTP
    with no leader (seen 2026-10-06 in the Jepsen harness, `jepsen/`). Every
    write fails until a leader exists, so `/readyz` answers `503` until then.
* **A cluster forms only of nodes that hold the same data, or none.** A
  cluster copies only what is written after it formed. So the lowest-ID node
  first asks every peer what it holds, and initialises when all of them hold the
  same rows in every realm as itself, or all are empty. Only the counters of the
  rate limits may differ. Until then it logs every
  peer that differs or does not answer, about every 30 seconds, and keeps
  asking. A node with data does so without a deadline and answers `/readyz`
  `503`; an empty one ends after the 120 s window. `POST /admin/cluster/bootstrap` answers `409` with the same reason.
  Stop the nodes, copy the data directory that holds the data you want to keep,
  without `raft.db`, to every node and start them again.
  For this comparison a node with data reads its whole store at each start until
  it belongs to a cluster. It logs `reading the whole store once` and
  `the store is read` with the time it took, and answers no request in between.
  The other nodes that hold data wait for it without a deadline. On a large
  store, give a liveness probe enough time for it.
* **A new node takes part in no cluster before it has asked its peers.** On its
  first start, a node asks every peer in `cluster.peers` whether it belongs to a
  cluster, also one without a cluster ID. Until all have answered no, it neither votes nor accepts a log entry,
  and about every 30 seconds it logs the peers that did not answer. When one
  answers yes, the process ends with an error that names the peer. If the node
  was a member and lost its data directory, it has forgotten its votes and writes
  that it had acknowledged: [replace it by a new node ID](#replace-a-dead-voter).
  If it was never a member, set `cluster.join_existing`. When every peer has
  answered no, the node records that in `raft.db` and does not ask again.
* **A member that lost its data ends, also with `cluster.join_existing`.** When
  its cluster still counts it as a voter, the process ends with the same advice.
  Not detected: a member that starts on an older copy of its own data directory
  that contains `raft.db`, such as a disk snapshot. So never start a member's ID
  without its own, current data directory.
* **An added node with other data does not join.** A node with
  `cluster.join_existing` whose data is not the data the cluster was formed from
  stores no log entry of the cluster, keeps its data, answers `/readyz` `503` and
  logs `OTHER_DATA` with what to do, about every 30 seconds. To keep its data,
  stop every node, replace the data directory of each other node by a copy of its
  data directory (without `raft.db`) and start them again. To keep the data of
  the cluster, start the refusing node on an empty data directory if it was never
  a member; [replace it by a new node ID](#replace-a-dead-voter) if it was one.
* **A single server grows into a cluster safely.** Whichever ID the new, empty
  machines have, no cluster forms until they hold a copy of its data.
* **`/readyz` in cluster mode** answers `503` with `"cluster": "no_leader"`
  while the node knows no leader, and with `"cluster": "no_quorum"` while it
  leads but no quorum has acknowledged it for over 3 s. A node restarted on
  its own last vote resumes as a leader with no quorum, so it reports
  `no_quorum` until a quorum is back. `"cluster": "raft_stopped"` means that the
  node's Raft core has stopped: restart the node. It answers `503` with
  `"cluster": "not_in_contact"` when the node is out of contact (see
  [Reads on a node out of contact](#reads-on-a-node-out-of-contact)): a follower
  whose leader died reports it within `cluster.read_lag_threshold_ms`, before its
  own election timeout (1.5–3 s) passes. It reports `"replication_lag"` while the
  node's applied entries lag beyond the threshold, and `"installing_snapshot"`
  while it installs a snapshot. A node whose `hearth.yaml` differs from the applied one
  reports `"config_differs"` (see
  [Changing `hearth.yaml` in a cluster](#changing-hearthyaml-in-a-cluster)). So does a node whose
  issuer or password pepper does not fit the other nodes (see
  [Settings that every node must share](#settings-that-every-node-must-share)). It reports
  `"config_not_compared"` for the moment after its start in which it asks them. A learner reports `"learner"` until it is
  promoted, also once it has caught up: it replicates, but counts towards no
  quorum (see [Joining a running cluster](#joining-a-running-cluster-clusterjoin_existing)).
  A node removed from its cluster reports
  `"removed"`, also after a restart: it no longer votes or campaigns, and logs at
  `ERROR` that it must be decommissioned. Do not reuse its data directory under
  any node ID. A removed learner learns it within about 10 s: after two
  election timeouts (6 s) with no `AppendEntries` from its leader, it asks the
  voters, which answer `REMOVED`. A node counts itself as removed only when a
  majority of the other voters it knows say so. Until then it logs at `WARN`
  which nodes said it.
* **A node whose Raft core stops ends its process.** The core stops for good
  when it cannot write or read its log or its store, for example on a full
  disk. The node then finishes the requests under way, logs the reason and
  exits with an error, so that its supervisor starts it again. Let the
  supervisor wait between two starts, and alert on repeated ones.
* A `cluster:` section with an empty `peers` list does **not** self-initialise,
  so it never gets a leader. When start-up has anything to write, the process
  exits before it serves HTTP (seen 2026-10-06 while writing
  `tests/cluster_serve_admin_status.rs`). Omit the `cluster:` section for a
  single node. A node with `cluster.join_existing` waits instead, with no
  deadline, until a member adds it.

### C-5 — Follower cache invalidation is partial (was: "followers never invalidate")

Earlier revisions of this section said followers contain no cache-invalidation logic at all. That
is no longer what the code does. Every node's identity engine is registered as the Raft state
machine's replicated-write observer (`impl ReplicatedWriteObserver for EmbeddedIdentityEngine`,
`src/identity/engine/state.rs`), and on every replicated put **and** delete it forwards:

- the row to the **RBAC engine**, which bumps the realm's decision-cache generation for role,
  permission and assignment rows (task 23.16) — so a role unassignment or permission revocation on
  the leader stops resolving on followers;
- the row to the **audit engine**, which drops its cached signed chain head (task 26.47). The
  leader alone continues a realm's audit chain; a follower sends it the event
  (`ForwardAuditedWrite`), so events recorded on several nodes at once stay in one chain
  ([CONSISTENCY.md](../dev/CONSISTENCY.md) W7);
- **revoked-token (JTI) rows** into the node's revocation cache;
- the replicated **control epoch**, which makes the node reload its control caches.

`tests/cluster_three_node_control_coherence.rs` covers a control asserted on the leader binding on
both followers and a token revocation on the leader binding promptly on both followers.

**What is still not established:** this is an allow-list of forwarded row types, not a general
cache-coherence protocol, and no test proves coherence for every cached type (for example
session-lookup caches). Treat a read served by a follower as up to `cluster.read_lag_threshold_ms`
behind the leader, plus the cache delays of [CONSISTENCY.md](../dev/CONSISTENCY.md) V1. A node
that loses contact with the leader refuses reads and credentials with `503` (R2, V2; see
[Reads on a node out of contact](#reads-on-a-node-out-of-contact)).

### C-6 — Cluster membership could not change after bootstrap (fixed)

Earlier releases set the membership once, from `cluster.peers`, when the
cluster first started. No node could be added or removed, so a dead voter
stayed a voter for good, and a 3-node cluster with one dead node tolerated no
further failure.

A running cluster's membership now changes online, through the
`/admin/cluster/members` routes and the `hearth cluster members` CLI (OpenSpec
change `cluster-membership-changes`, #942; see
[Changing the membership](#changing-the-membership-hearth-cluster-members)):

* A new node starts with `cluster.join_existing: true` and joins as a
  **learner**: a member that replicates the log but does not vote. It becomes
  a voter once it has caught up, and once its node ID, cluster ID, build and
  key-encryption key match the cluster's.
* Every change to the voters goes through **joint consensus**: for the length
  of one change, a decision needs a majority of the old voters and a majority
  of the new voters. One change runs at a time.
* The leader refuses a change that would leave fewer voters than before and
  fewer than 3, or no majority among the voters in contact with it.
* A removed node's ID is **retired** for the life of the cluster: no node can
  join under it again. A removed node stops voting and campaigning.
* If the leader stops during a change, the next leader finishes it.
* `cluster.peers` seeds the first membership only. After that, each node takes
  the membership from its `raft.db`.

Covered by `tests/cluster_membership.rs` (add, promote, remove, replace, and a
joint change that the next leader finishes) and
`tests/cluster_serve_admin_status.rs::the_cli_replaces_a_dead_voter_end_to_end`.

**What did not change.** Editing `cluster.peers` and restarting still changes
nothing. Never restart a member's node ID on an empty data directory: the node
has forgotten its Raft vote, which Raft's safety proof does not allow for, and
the peer checks do not catch every case ([CONSISTENCY.md](../dev/CONSISTENCY.md) G9).
Replace the node by a new node ID instead
([Replace a dead voter](#replace-a-dead-voter)). A node keeps its address for
life: to move a node, replace it. Every change is an operator action; Hearth
adds or removes no node on its own.

### H-3 — Writes to a follower: forwarded to the leader (fixed)

Earlier releases refused every write that reached a follower (`raft: not the leader`, an HTTP
500), so user creation, token issuance and **every login** (a login writes a session) failed on
`(n-1)/n` of the nodes behind a load balancer.

A follower now **forwards the write to the leader** inside the cluster — standard Raft
client-request forwarding, as in etcd and Consul (`src/cluster/engine.rs`,
`propose_with_response`):

1. The follower sends the replicated command to the current leader over the existing peer mTLS
   channel (the `ForwardWrite` RPC on `cluster.peer_address`). It is authenticated exactly like
   the Raft RPCs: both ends present certificates signed by the cluster CA. No client-facing port
   or redirect is involved, so clients and load balancers need no leader awareness.
2. The leader proposes it and answers once it has committed and applied it, with the log index
   and the result (a conditional write's outcome, such as a single-use claim, travels back
   with it).
3. The follower waits until **its own** state machine has applied that log index before it
   answers, so a caller reads its own write on the node it wrote to — a login served by a
   follower can use its session on that follower straight away.

**Exactly once.** A forwarded write is retried — once, on a newly elected leader — only when it
provably never entered the Raft log: the leader could not be reached at all, or it answered that
it is no longer the leader without proposing the write. Once the request may have reached a
leader that proposed it (the connection dropped mid-call, the leader's commit wait timed out, the
leader died), the outcome is unknown and the write fails instead of being retried: a retried single-use claim
would answer "already used" for the caller's own write, and a retried counter increment would
count twice. The caller should re-read before retrying, exactly as for a
`cluster.write_timeout_ms` timeout on the leader itself.

**What clients see.** A write the cluster cannot serve right now answers **`503 Service
Unavailable`** with a `Retry-After` header (2 s) and one of two stable codes
([error codes](./error-codes.md#cluster-availability)):

| `error_code` | When | What to do |
|---|---|---|
| `HEARTH_CLUSTER_UNAVAILABLE` | No leader reachable within the bound, a limit of writes at once is reached, or this node's reads fenced by replication lag. Nothing was written. | Retry after `Retry-After`. |
| `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN` | The leader died or the connection dropped mid-call, a commit wait expired, the write committed but this node has not applied it yet, or the request had made a write before the node lost the cluster. If the write does take effect, it does so before any write you send after this answer. | Send the same request again with the same [`Idempotency-Key`](#repeat-a-request-safely). Without a key: re-read, then retry only if the write is absent. |

#### Repeat a request safely

A `PUT` or a `DELETE` can simply be sent again: the result is the same. For a `POST` or a `PATCH` to
`/admin/` or SCIM, send an `Idempotency-Key` header. Use a new random value, such as a UUID, for each change, and the same value when you repeat
the request after an unknown outcome, a `504` or a lost connection. Any node may get the repeat.

| Answer to the repeat | Meaning |
|---|---|
| `409` with `HEARTH_REQUEST_REPEATED` | The first request made its change, or at least the first step of it. This one changed nothing. Read the current state. If a part is missing, for example sessions that a suspended realm should no longer have, send the request with a new key. Do the same when the first request ended with an error after its first step: a SCIM group that could not be filled is removed again, and a password email that could not be sent (`502`) was not sent. A client secret that was in the lost answer is not shown again: make a new one. |
| Another refusal, such as `409` for a user that exists or `404` for one that is deleted | The state already holds the change, or another client changed it. This request changed nothing. |
| A success | The first request had changed nothing, and this one made the change. Or there was nothing left to change: giving a role that the user already has answers `201`, and a `PATCH` with the values that are already stored answers `200`. `/admin/users/bulk` answers `200` with one result for each user: read them. |
| `503` | As above. Repeat it again. |

A key is one value of 1 to 255 visible ASCII characters; another value answers `400`. It belongs to
one method, path and `X-Realm-ID`, not to the caller or the content, so two programs that send the
same simple key, such as `1`, block each other. Hearth remembers it for 24 hours after the change. Without
the header nothing changes. The header also works on a server with one node.

Four kinds of requests do not take the header and answer `400` to it: `/admin/users/import`,
`/admin/realms/{id}/move-users`, `/admin/backup/restore` and `/admin/cluster/`. Read the state before you repeat one of them.

**Many writes at once.** Each node runs at most 256 write requests to `/admin/` and `/ui/` and 512
identity calls at the same time, and 1,024 more of each wait. The leader has at most 200 writes in
flight (more with a `cluster.read_lag_threshold_ms` above the default), and the others wait for a
place. A request that finds no place in the queue, or gets none within `cluster.write_timeout_ms`,
answers `503` with one of the two codes above. `/readyz`, `/healthz`, metrics and token checks do not
wait in these queues. A sign-out or a revocation does: it waits for the writes before it, like every
other write.

A request that takes longer than `operational.request_timeout_secs` (default 30 s) answers `504`
with `request timed out`. Treat that as an unknown outcome too: re-read before you retry. The
server does not stop the work it has begun. If the request makes several changes, the ones not
yet made when the `504` goes out can still follow, also after a write that you send next. In a
cluster the server refuses to start with a timeout that is not more than 3 s longer than
`cluster.write_timeout_ms`, so the smallest value with the default write bound is 14.

Most changes write an audit event after the change itself. If the node loses the cluster between
the two, it keeps the event on its own disk, also over a restart, and logs a line at `WARN`, "the
cluster could not take an audit event; this node keeps it and writes it later". The node
waits until the first attempt can no longer arrive, 18 seconds with the default `write_timeout_ms`.
Then it sends the events to the leader, oldest first, and each one is in the audit log once, as a
rule within half a minute after a leader answers again. A late
event holds the time of the change in `metadata.changed_at_micros`; its `timestamp` is the time at
which it was written. Webhooks get it then. The request itself still answers as described above, so
a client can read "unknown outcome" for a change whose event follows.

An event can still be missing in these cases:

- The node dies between the change and its event. The client got no answer then.
- The write of the change itself had an unknown outcome. The client reads
  `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN` and the node cannot tell whether there is a change to
  record. If the change is there after all, it has no event.
- An account loses the sign-in methods that it got before its address was verified. The
  `credential_changed` event for that is written with the next change of the account. It is missing
  if the account is deleted before.
- The node never comes back, or its disk is lost, while it keeps events. Before you
  [replace a voter](#replace-a-dead-voter) that still starts, let it run in the cluster for a minute.
- The node cannot read an event that it kept, for example after a downgrade. The event stays on the
  disk, and each start of the node logs a line at `ERROR` with its key.
- The node keeps 10,000 events already, its disk is full, or the event is refused for a reason that
  waiting does not change. The node logs a line at `ERROR` with the action.

The kept events hold what the audit log holds, also personal data. They are neither replicated nor
part of a backup, and the events of a realm that was deleted meanwhile are dropped.

Neither body carries peer addresses or other internals; those are logged at `WARN` on the node.
Earlier builds answered all of these with a generic `500`.

**Metric.** `hearth_cluster_forwarded_writes_total{outcome}` counts every forwarded write on the
forwarding node, except `too_late`, which the leader counts, by one of a fixed set of outcomes: `committed`, `not_applied_locally`,
`not_leader`, `too_late`, `unreachable`, `busy`, `rejected`, `outcome_unknown`. All eight series
exist (at 0) from the first scrape. `too_late` counts forwards that this
node refused as the leader because they were too long on the way; nothing was written, and the
sending node sends the write again if it still waits for the answer. Alert on a sustained rate of `outcome_unknown`, `unreachable` or `busy`.

**Bounds.** Finding a leader plus the forwarded call are bounded by `cluster.write_timeout_ms`
(default 10 s) plus 2 s; the follower's wait for its own apply is bounded by
`cluster.write_timeout_ms` again (on expiry the write is durable but the call fails with
`...did not apply it within ... ms`, and the write appears on that node once it catches up). A
leader serves at most **256** forwarded writes at once and refuses the next one immediately
(`busy`). A single replicated write — on the leader or a follower — is limited to **4 MiB**
(see [Peer transport](#peer-transport-and-message-sizes)). While no leader is elected, a
follower's write waits for the election within that bound and then fails with
`HEARTH_CLUSTER_UNAVAILABLE`.

**What did not change.** Only writes are forwarded. Reads are still served locally by every node
in contact, up to `cluster.read_lag_threshold_ms` behind the leader (C-5); the cold-start write set still runs only on the leader
([G-1](#g-1--a-cold-cluster-could-not-be-bootstrapped-fixed)). Covered by
`tests/cluster_follower_write_forwarding.rs` (writes, a login and a single-use claim issued to a
follower; a lost reply applied once and never retried; the leader killed mid-forwarding).

### Reads on a node out of contact

A cluster node serves a read, and accepts a token or session, only while it is **in contact**
([CONSISTENCY.md](../dev/CONSISTENCY.md) R2, V2):

* a **follower**, within `cluster.read_lag_threshold_ms` (default and minimum 1250 ms) of the
  time, on its own clock, that the last `AppendEntries` it accepted echoes back: the follower's
  answer to the leader's previous request, which the leader received before it sent this one.
  The leader must have had a quorum acknowledgement less than 2 s before it sent the request,
  and the follower must have applied that leader's commit index. A request held up on the wire
  (for example in a TCP buffer during a partition) therefore counts from before it was sent,
  not from when it arrived;
* a **leader**, within `cluster.read_lag_threshold_ms` of its last quorum acknowledgement.

A node that is not in contact, whose applied entries lag beyond the threshold, or that is installing
a snapshot answers reads **`503 Service Unavailable`** with `HEARTH_CLUSTER_UNAVAILABLE` and a
`Retry-After` header. Bearer token checks, session lookups, refresh, introspection and
`/oauth/authorize` answer the same `503`, even for a token or session the node has cached: the
node cannot tell whether it was revoked. `/readyz` reports `"cluster": "not_in_contact"`,
`"replication_lag"` or `"installing_snapshot"`. A snapshot install keeps the node refusing until
the first `AppendEntries` after the install and its cache rebuild, whatever the threshold.

**What to do.** Put the nodes behind a load balancer that honours `/readyz`, and have clients
retry a `503` `HEARTH_CLUSTER_UNAVAILABLE` on another node. Do not treat it as a sign-out: the
token may still be valid. A browser whose request reaches such a node is sent to the sign-in
page; route browser traffic by `/readyz` too.

The Raft heartbeat setting is 250 ms, and openraft sends a heartbeat on each of its ticks, every
375 ms. Each heartbeat's contact counts from the follower's answer to the previous one, so it is
one tick old when it arrives and must last until the next heartbeat; if one answer is lost, the
next heartbeat echoes the answer before it again, and the contact must last three ticks. The
smallest threshold, 1250 ms, is three ticks plus a 125 ms margin. `hearth config validate` and
`hearth serve` refuse a `cluster.read_lag_threshold_ms` below 1250 ms. After an election, a node restart or a healed partition, a follower is in contact again
after one round trip with the leader.

### Peer transport and message sizes

Peer RPCs (`AppendEntries`, `Vote`, `InstallSnapshot`, `ForwardWrite`, `ForwardAuditedWrite`) are **CBOR**, with keys,
values and snapshot chunks written as byte strings (one byte per byte). The limits fit together
so that no message a node builds exceeds what its peers accept (`src/cluster/wire.rs`):

| Limit | Value | Effect |
|---|---|---|
| Peer gRPC message (server and client, both directions) | 16 MiB | Hard ceiling on any peer message. |
| One replicated write | 4 MiB (estimated before proposing) | A larger write is refused up front, on the leader or a follower, instead of stalling replication. |
| One `AppendEntries` batch | 2 MiB, less on a slow link | openraft batches up to 300 entries; a batch over the limit is cut and the rest sent next (openraft's partial success). When a follower does not answer in time, the next batch to it is half as large (at least 64 KiB); each answer adds 64 KiB again. An entry over the limit travels alone, or in pieces if the link is too slow for it. |
| Snapshot chunk | 4 MiB | A snapshot of any size is sent in chunks. |
| One write of the user-search index | 256 KiB | A merge after an import or a restore is sent in several writes. |

Each send to a follower must be answered within 250 ms. An entry that needs longer, such as a write
of 4 MiB on a link below about 150 Mbit/s, is sent in pieces, each with a heartbeat of the leader.
After the first piece that does not arrive in time, the pieces are 64 KiB and grow only while they
arrive quickly.
The follower puts it together before it writes it to its log, so a large write on a slow link takes
longer but does not stop the copy or cost the leader its place. The smallest piece is 64 KiB, so each
link needs at least 3 Mbit/s. Measured with a write of 4 MiB in a three-node cluster on one machine
with 4 cores: at 5, 10 and 20 Mbit/s no node refused a read, and the leader waited at most 0.65 s for the
answer of a majority. At 5 Mbit/s the write takes longer than `cluster.write_timeout_ms` and answers
`503` with `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`. A follower that cannot be reached is
tried again after a pause of 50 ms, which grows to 500 ms.

Measured with three nodes, 60,000 users and 1 ms delay: at 60 Mbit/s a follower that was away for
40 s under writes was ready again after 19 s, at 100 Mbit/s after 9 s and at 1000 Mbit/s after 3 s.

Earlier builds sent JSON, where a byte string costs ~3.6 bytes per byte, under tonic's default
4 MiB limit: a follower more than ~1 MiB behind, a single write over ~1 MiB, or any snapshot over
~1 MiB produced a message the peer refused on every retry, and replication to it **stalled
silently for good** (`tests/cluster_peer_message_size.rs`). Earlier builds also served a lagging
follower only a snapshot the leader had *installed*, never one it had *built*: a leader that had
purged its log (as it does after every snapshot) failed with `snapshot not found` the first time a
follower needed one, which stopped that leader's Raft core. Both are fixed; the encoding change
means every node must run the same build (a full-cluster restart, as the
[upgrading guide](./upgrading.md) already requires).

### The Raft log on the disk

`raft.db` holds the newest writes of the cluster until a snapshot covers them. Each log entry is
encrypted with AES-256-GCM. A node makes a new data key after every start, wrapped by the system KEK
like the data keys of the other files. The node's vote, its log positions and the cluster ID, in the
same file, are not encrypted. Only the user that runs Hearth can read the file (mode `0600`).

Earlier versions wrote these entries unencrypted. The first start of this version writes `raft.db`
again, encrypted, and puts the new file in the place of the old one. This needs as much free disk
space as `raft.db` has. Without it, the node starts all the same, encrypts new entries, logs a
warning and tries again at its next start. `hearth_raft_log_unencrypted` is 1 until then.

> **Old copies stay readable.** The blocks of the old file are given back to the file system, not
> overwritten, and a copy of the data directory made before the upgrade holds the old `raft.db`.
> Delete such copies when you no longer need them to roll back. If somebody else may have read the
> disk, replace the node: remove it from the cluster and add a new node with a new disk
> ([Remove a node](#remove-a-node)), then change the secrets that were written while the
> old version ran.

### Exclusive `data_dir` lock

Hearth holds an OS-level advisory flock on the `data_dir/LOCK` file for the lifetime of the process. A second process attempting to open the same `data_dir` will fail immediately with `StorageError::AlreadyLocked`.

This lock is process-scoped and cannot be shared across nodes. Each node in a cluster must use a completely separate `data_dir` on separate storage. You cannot point two nodes at the same directory or network share.

**In Kubernetes:** Use `accessMode: ReadWriteOnce` and a separate PVC per pod. A `ReadWriteMany` mount shared between pods will trigger the lock and prevent startup.

### P-1 — The write rate depends on the disk

A write is answered after a majority of nodes has it in the log on disk and the node that answers
has applied it. A node syncs its disk once for all entries that it applies together, so many
writes at the same time share the syncs. Up to 6.0.0 each entry had its own sync.

Measured on 2026-12-31: three nodes, the load program and all disks on one machine with 4 cores.
Each request creates a group, with its audit event, on one of the three nodes in turn.

| Requests at the same time | Fast disk, 6.0.0 | Fast disk, now | Sync takes 10 ms longer, 6.0.0 | Sync takes 10 ms longer, now |
|---|---|---|---|---|
| 1 | 112 per second | 109 per second | 11 per second | 11 per second |
| 16 | 449 per second | 455 per second | 36 per second | 49 per second |
| 64 | 541 per second | 589 per second | 45 per second | 73 per second |

One node with 6.0.0 on the same fast disk: 400, 862 and 853 per second.

**Consequence:** a cluster takes fewer writes than one node, and a slow disk sync limits it most.
Logins, token issuance and admin changes are all writes. Use local SSDs or volumes with a sync time
of about 1 ms or less, and measure your own load.

### ~~P-2 — Raft snapshots are kept in memory only~~ (fixed)

A node keeps its latest Raft snapshot as a file in `{data_dir}/raft-snapshots/`, encrypted under
its system KEK like its SST and WAL files. The snapshot is built from one point-in-time view of the
store. It is streamed to a follower in 4 MiB chunks into a file there, and checked whole (counts and a
SHA-256) before the follower's store changes. The install then restores it a batch of rows at a
time. Neither side holds the store in memory: at 1,000,000 users a build or an install needs
well under 512 MiB of extra memory (`examples/snapshot_memory.rs`, `docs/perf/snapshot-memory.md`).
After a restart the node serves its snapshot file again.

Disk: during a build, the node holds the new file, the previous one, and the SST files that the
build's storage view pins. Allow about twice the compressed store size free in the data directory.
The `raft-snapshots/` directory needs no backup: a node rebuilds or receives a snapshot when it
needs one. Snapshot files from before this release do not exist (snapshots were in memory), so
nothing migrates. Every node of a cluster must run a release with the same snapshot format,
because the format changed.

---

## When Clustering Will Be Production-Ready

The Wave 5 roadmap items covering clustering are:
- **HEA-2177 (W5-1)** — RBAC/claims cache invalidation on followers (C-5; partially addressed — RBAC, audit, revoked-token and control-epoch rows are now forwarded, see C-5)
- ~~**HEA-2178 (W5-2)** — Online membership changes via `add_learner` / `change_membership` (C-6)~~ — done (`cluster-membership-changes`)
- ~~**HEA-2173 (W3-3)** — Follower-write 307 redirect to leader instead of HTTP 500 (H-3)~~ — superseded: followers forward writes to the leader inside the cluster (H-3, fixed)
- ~~**P-1** — Batch the disk sync per applied batch of Raft entries (group commit on apply)~~ — done: one disk sync for all entries that are applied together
- ~~**P-2** — Persist Raft snapshots to disk~~ — done (`cluster-file-snapshots`)

The open items of [CONSISTENCY.md](../dev/CONSISTENCY.md) (G1 to G9) are done too. What is left: the check of
every cached type (C-5), and a cluster has not been part of an external penetration test. Hearth ships
**no supported multi-node path** until its label changes.

Until then, the production deployment model is a single node with external backups and a tested restore ([Disaster Recovery Guide](./disaster-recovery.md#supported-deployment-shape)). If your reliability requirements exceed what a single node provides, contact us to understand the timeline.

---

## Experimental Usage (Development and Evaluation Only)

If you are evaluating cluster behaviour for integration work or contributing to the clustering implementation, the following documents the current API. Do not run this in production.

> **Cluster init failure is fatal.** If a `cluster:` section is present in `hearth.yaml` and Raft initialization fails (for example, because peer nodes are unreachable), Hearth exits non-zero. It does **not** fall back to running as a standalone single-node writer. To run single-node, omit the `cluster:` section entirely.

> **Startup emits an EXPERIMENTAL warning.** When the `cluster:` section is present, Hearth logs a `WARN`-level message at startup indicating that cluster mode is experimental and not production-supported (HEA-2154).

### Prerequisites

Before enabling cluster mode in a test environment:

1. **NTP on every node.** Every node stores the same time for a record: the time of the node that handled the request ([CONSISTENCY.md](../dev/CONSISTENCY.md) C3). Records from two nodes can thus be out of order by the offset between their clocks, and expiry checks use each node's clock (60 s tolerance). Clocks must be NTP-synchronized.

2. **Mutual TLS certificates.** All inter-node gRPC connections (the internal Raft peer transport, `cluster.peer_address`; Hearth has no public gRPC API) are mTLS — plaintext is unconditionally rejected. You need:
   - A CA certificate shared by all nodes
   - A leaf certificate and private key for each node, signed by that CA

3. **Port reachability.** Each node's `peer_address` port (default `8421`) must be reachable from all other nodes. On the node with the lowest ID, `peer_address` must be the IP address that the others dial: that node stores it in the membership when it forms the cluster, so `hearth config validate` and `hearth serve` refuse a wildcard such as `0.0.0.0` there.

4. **Separate `data_dir` per node.** The exclusive directory lock means no two nodes may share a `data_dir`.

5. **The same `HEARTH_MASTER_KEY` and key-encryption key on every node.** The key-encryption key wraps data that *replicates*: a row encrypted by one node must be decryptable by the others. `HEARTH_MASTER_KEY` wraps only the node's own files, so nodes may have different values while you [rotate it](./config-migration.md#host-key-master-key-rotation) node by node. Generate each value **once** for the whole cluster and distribute it — do not run `openssl rand -hex 32` per node. With another key-encryption key than the one its data was written with, for example after a restored data directory, a node does not start and names `HEARTH_KEK` in the error: set the old key again, or [rotate the key](./config-migration.md#key-encryption-key-hearth_kek-rotation). Every node also needs the full set of settings that are [mandatory in production](configuration-reference.md#mandatory-in-production):

   | Setting | Where | Must match across nodes? |
   |---|---|---|
   | `HEARTH_MASTER_KEY` (env) | environment | **Yes** |
   | `security.key_encryption_key` (or `HEARTH_KEK`) | YAML or environment | **Yes** |
   | `server.tls_cert_path` + `server.tls_key_path`, **or** `server.trust_forwarded_proto: true` with a non-empty `server.trusted_proxies` | YAML | No — per node |

   `hearth config validate` reports this on the success path for any
   configuration with a non-empty `cluster.peers` — both when
   `HEARTH_MASTER_KEY` is unset and, because nothing local can compare one
   node's value against its peers', when it is set (task 26.51). It is a
   warning, not an error: the key is a property of the machine, not of the file
   being validated, so validating a cluster config on a laptop stays legal.
   The single-node host-key check only says the variable is missing on the
   host running the check; the cluster note adds that every node must carry
   the same value. A `{data_dir}/hearth.host_key` file never stands in for the
   variable outside `--dev`.

---

### Generating Certificates

Any PKI tooling works. A minimal setup with `openssl`:

```bash
# 1 — CA
openssl req -new -x509 -days 3650 -nodes \
  -subj "/CN=hearth-cluster-ca" \
  -keyout ca.key -out ca.crt

# 2 — Leaf key + CSR for node 1 (repeat steps 2 and 3 for each node, with its
#     own CN, address and node ID; also for a node you add later)
openssl req -new -nodes \
  -subj "/CN=hearth-node-1" \
  -keyout node1.key -out node1.csr

# 3 — Sign it. The SAN is REQUIRED and names two things:
#     - the address the peers will actually dial (rustls verifies the peer
#       against subjectAltName and ignores the Common Name);
#     - the node's cluster.node_id, as the URI urn:hearth:node:<id>.
#     A leaf without either fails every peer RPC.
openssl x509 -req -days 3650 \
  -extfile <(printf "subjectAltName=IP:10.0.0.1,URI:urn:hearth:node:1") \
  -CA ca.crt -CAkey ca.key -CAcreateserial \
  -in node1.csr -out node1.crt
```

Use `DNS:node1.example.com` instead of the `IP:` entry when `peers[].address`
names a hostname rather than an IP. Verify before deploying:

```bash
openssl x509 -in node1.crt -noout -ext subjectAltName
# X509v3 Subject Alternative Name:
#     IP Address:10.0.0.1, URI:urn:hearth:node:1
```

A certificate without the address fails the TLS handshake. A certificate
without `URI:urn:hearth:node:<id>`, or with another node's ID, fails every
peer RPC: the node it dials refuses it with `CERTIFICATE_MISMATCH`, and a node
dialling it refuses the handshake ("the peer certificate names no node ID").
Each node needs its own certificate; nodes cannot share one.

Every peer RPC also carries the cluster's ID and the sender's and receiver's
node IDs. A node refuses an RPC meant for another node ID (`WRONG_NODE`), from
another cluster (`WRONG_CLUSTER`) or from a removed node (`REMOVED`), and a
forwarded write or membership call, or a promotion preflight, from a node
outside its membership (`NOT_A_MEMBER`). It logs a refusal at `WARN` at most
once every 30 seconds. It serves the Raft RPCs of a leader or candidate that
its own membership lacks: a node that is behind holds an older membership. The
cluster ID is a random UUID: the node that initialises the cluster generates
it, and every other node that holds none adopts it from the first leader whose
`AppendEntries` or snapshot chunk its Raft accepts. Each node keeps it in
`raft.db`, written before it answers that leader.

---

### Configuration

Each node gets its own `hearth.yaml`. The `cluster.node_id` and `cluster.peer_address` are unique per node; the CA cert is the same on all nodes. `cluster.peers` lists the other voters. It seeds the cluster's first membership only: after that, the membership lives in `raft.db` (see [`cluster.peers` after a membership change](#clusterpeers-after-a-membership-change)). `peer_address` must be an IP address and port, because the node binds it: `hearth config validate` refuses a host name, and `hearth serve` exits if it cannot bind the address. A `peers[].address` may be a host name.

**Node 1 (`hearth-1.yaml`):**

```yaml
oidc:
  issuer: "https://auth.example.com"

server:
  # Distinct per node only when several nodes share a host (evaluation).
  # On separate hosts every node can keep the default 8420.
  port: 8420
  tls_cert_path: "/etc/hearth/certs/https-node1.crt"
  tls_key_path:  "/etc/hearth/certs/https-node1.key"

security:
  # The names clients may use for a node. Without this list a node answers only the
  # host of `oidc.issuer`, and refuses the commands below, which call one node by its
  # address. Keep the list the same on every node.
  allowed_hosts: ["auth.example.com", "10.0.0.1", "10.0.0.2", "10.0.0.3"]
  # REQUIRED in production, and IDENTICAL on every node — see Prerequisites §5.
  # Prefer the HEARTH_KEK environment variable to putting it in YAML.
  key_encryption_key: "<64 lowercase hex chars, generated once for the cluster>"

storage:
  data_dir: "/var/lib/hearth/data"

cluster:
  node_id: 1
  # REQUIRED: cluster mode is experimental, and startup refuses a `cluster:`
  # section without this line (#650).
  experimental_opt_in: true
  peer_address: "10.0.0.1:8421"
  peers:
    - id: 2
      address: "10.0.0.2:8421"
    - id: 3
      address: "10.0.0.3:8421"
  tls_cert_path: "/etc/hearth/certs/node1.crt"
  tls_key_path:  "/etc/hearth/certs/node1.key"
  tls_ca_cert_path: "/etc/hearth/certs/ca.crt"
```

**Node 2 (`hearth-2.yaml`):** Same, but `node_id: 2`, `peer_address: "10.0.0.2:8421"`, `tls_cert_path/key_path` point to node 2's leaf cert.

**Node 3:** Analogous.

> Note the two certificate pairs. `server.tls_cert_path` is the node's **HTTPS**
> identity for client traffic; `cluster.tls_cert_path` is its **peer mTLS**
> identity for Raft. They are unrelated and are not interchangeable.

> Every node must also have `HEARTH_MASTER_KEY` exported in its environment,
> with the same value on all three. It is not a YAML key and `hearth config
> validate` does not check for it.

> All config fields are documented in the [Configuration reference](configuration-reference.md#cluster).

#### Joining a running cluster (`cluster.join_existing`)

A new node that joins a running cluster sets `cluster.join_existing: true` and
leaves `cluster.peers` empty:

```yaml
cluster:
  node_id: 4
  experimental_opt_in: true
  join_existing: true
  peer_address: "10.0.0.4:8421"
  tls_cert_path: "/etc/hearth/certs/node4.crt"
  tls_key_path:  "/etc/hearth/certs/node4.key"
  tls_ca_cert_path: "/etc/hearth/certs/ca.crt"
```

Such a node:

* never initialises a cluster, also when it has the lowest node ID, and does
  not read `cluster.peers` (`hearth config validate` warns when both are set);
* answers `409` to `POST /admin/cluster/bootstrap`;
* waits for a member to add it with no start-up deadline, and until then logs
  at `INFO` every 30 s the `hearth cluster members add` command that adds it.
  It serves HTTP once it is added and the system realm has replicated to it. A
  node started on a copy of the seeded store holds the system realm already,
  and still waits to be added;
* answers `/readyz` `503` with `"cluster": "learner"` until it is promoted, so a
  load balancer keeps it out.

**Its data directory.** On a cluster formed from a seeded or restored store
(see [System-realm tokens](#system-realm-tokens)), start the new node on an
empty data directory or on a copy of that same store, which holds no
`raft.db`. Never copy a member's data
directory: its `raft.db` holds that member's Raft state. A new node catches up
from a snapshot of the leader's store, then from its Raft log. Rows written
before the log began are in no log entry, so before an add, a leader whose log
was never purged takes a snapshot and purges its log up to it: a node started
on an empty directory then gets those rows too (#942). A copy of any other store
is refused (`OTHER_DATA`), and so is every copy when the cluster was formed by a
release that did not record what it was formed from: use an empty directory. On a large store the
first add can answer `503` `HEARTH_CLUSTER_UNAVAILABLE` until the leader's
snapshot is built (about 44 s for 1M users) and adds nothing: retry the add
(the `hearth cluster members add` CLI retries it).

Without the key, a new node ends when one of its `peers` answers that it belongs
to a cluster. Once the node has joined, the key has no effect: remove it,
and set `cluster.peers` to the cluster's other voters (see below).

#### `cluster.peers` after a membership change

`cluster.peers` seeds a new cluster's first membership only. A restart takes the
membership and every peer address from `raft.db`, so a node starts whether or
not its file is current. A cold re-bootstrap from a backup reads the file,
though. So at start, and after each membership change it applies, a voter
compares the voter IDs that it and its `cluster.peers` name with its Raft
membership. On a difference it logs one `WARN` naming both sets, and
`GET /admin/cluster/status` reports `"peers_drift": true`. Addresses are listed
in the warning but not compared: a node keeps its address for life, and
another node's file may name it by host name.

After every membership change, update `cluster.peers` on every node to name the
other voters. A learner, and a node in the joint phase of a change, are not
checked.

---

### Changing `hearth.yaml` in a cluster

`realms` (without `web`), `auth` and `email.branding` go into the shared store, so they must be the
same on every node. Only the leader applies them:

1. **Put the new file on every node first.** When the leader has applied it, a node that does not have
   it is not ready, and its load goes to the others.
2. Run `hearth config reload` on every node. The leader applies the file. The other nodes take it over
   within a few seconds. The command waits for the answer of its node and prints it. The leader answers `GET /admin/cluster/status` with `"role": "leader"`.

A restart works too: a leader applies its file when it starts, or when it becomes the leader, if the
cluster never applied that file. It does not apply a file again that a later file replaced, so a node
with an old file cannot put old settings back. **To go back to an earlier file**, put it on every
node and run `hearth config reload` on the leader. A restart alone does not go back: every node then
stays not ready until that reload.

A node whose file differs from the applied one logs it and answers `/readyz` with `503` and
`"cluster": "config_differs"`, and with the way out. So does `config_differs` in
`GET /admin/cluster/status`. It keeps serving requests, but a load balancer takes it out. When the
applied file is on its disk, it becomes ready by itself. During a rolling restart the nodes with the
new file are therefore not ready until the leader has it. Go on without waiting for them. **If your rollout waits for each node to be
ready** (a Kubernetes StatefulSet does), it stops at the first node: change the file on every node and
reload instead of restarting. Hearth compares the values after it has
filled in the `${VAR}` references, so a different environment variable counts as a different file.

If a part of the file cannot be applied, the rest of the file is applied and the file does not count as
applied. The leader tries again, after 2 seconds and then with a growing pause of up to one minute,
and a new leader goes on with it. Until then every node says so: see
[When a part of the file cannot be applied](./configuration-reference.md#when-a-part-of-the-file-cannot-be-applied).
`GET /admin/cluster/status` lists the realms and parts in `config_not_applied`.

### Settings that every node must share

The other settings of `hearth.yaml` take effect on each node on its own, after a restart. Each node
compares them with the other nodes when it starts, when the leader changes, and every 10 seconds.
Only keyed digests go to the other nodes, over the peer connection. No value does.

| Setting | A node with another value |
|---|---|
| `oidc.issuer`, `token.issuer` | is **not ready**: `/readyz` answers `503` with `"cluster": "config_differs"` and the name of the setting |
| `security.password.pepper` | is **not ready** in the same way, if it cannot check the passwords that another node stores, or the other way round |
| `security.key_encryption_key` | does not start, because it cannot open the stored keys |
| all others, for example token lifetimes, rate limits, `allowed_hosts` and `realms.<name>.web` | stays ready. Its log and `settings_differ` in `GET /admin/cluster/status` name the settings that differ from the leader's file |

`cluster`, `storage`, `observability`, `metrics`, `operational`, and the addresses, certificates and
`assets_dir` of `server` belong to the node and are not compared. The metric
`hearth_cluster_settings_differ` counts the settings that differ.

The value that the majority of the voters has is the right one. Without a majority it is the leader's.
A voter that stops or restarts keeps its vote until it answers again, with the values that it had. A
node of an earlier version sends no digests and is not compared. A node that hears neither the
leader nor a majority keeps its last result, and is not ready if it has none yet; the leader itself
needs a majority. If a node that starts hears that values differ, it waits up to 10 seconds for the
voters that did not answer yet before it says which value is right. A node that is not ready still
answers requests that reach it, so let your load balancer follow `/readyz`.

**To change the issuer**, change it on every node, then restart one node after the other. Do not wait
for a restarted node to become ready: it is not ready until the majority has the new value. A rollout
that waits (a Kubernetes StatefulSet does) stops at the first node, so restart the others by hand.
When all nodes have the new value, all are ready. Tokens with the old issuer are no longer accepted.

**To change the password pepper** without a node that is not ready, use three steps, and restart every
node, one after the other, in each step:

1. Keep `version` and `key_hex`. Put the **new** pepper in `previous_version` and `previous_key_hex`.
   Every node can now check passwords with the new pepper, and none stores one yet.
2. Swap them: the new pepper in `version` and `key_hex`, the old one in `previous_version` and
   `previous_key_hex`.
3. When `hearth migrate rotate-pepper` says that no password uses the previous pepper, remove the two
   `previous_*` keys. (What it means when only earlier passwords still use it:
   [configuration reference](./configuration-reference.md#securitypasswordpepper).) Run it on one stopped node, or on a copy of its data directory.

The first pepper of a cluster has no such first step: a node without a pepper cannot check a
password that was stored with one. Restart the nodes shortly after each other.

### System-realm tokens

`/admin/cluster/*` needs a token for the **system realm** (the nil UUID,
`00000000-0000-0000-0000-000000000000`) that carries `hearth.admin`, sent with that UUID as
`X-Realm-ID`.

**On a running cluster, mint it in the admin console**, at the public address: the host of
`oidc.issuer`, for example `https://auth.example.com/ui/admin/login`. The console refuses a sign-in
at the address of one node (`https://10.0.0.1:8420`), because the page belongs to another site
there. It does not matter which node answers. Sign in with an operator-console account holding
`realm.admin`, open **API Tokens**
(`/ui/admin/api-tokens`), pick a lifetime (1 to 60 minutes, default 15) and confirm with your
password and your second factor (see the [realm admin API](./admin-api.md#realms)). The token's
session and its audit record are ordinary writes, proposed through Raft: once they commit, the
token validates on **every** node, and revoking its session on the leader revokes it on every node
in contact with the leader
(`tests/cluster_three_node_control_coherence.rs::an_operator_token_minted_on_the_leader_validates_and_revokes_on_both_followers`).
A node cut off from the cluster never learns of the revocation, so it accepts no token at all:
within `cluster.read_lag_threshold_ms` of losing contact it answers every bearer request `503`
`HEARTH_CLUSTER_UNAVAILABLE` ([CONSISTENCY.md](../dev/CONSISTENCY.md) V2). Before this check, in
the Jepsen `revocation-isolated` test (2026-10-06), the cut-off node accepted a revoked session for
the whole 4 s it was watched.
On a follower both the console login and the mint are writes that the follower forwards to the
leader ([H-3](#h-3--writes-to-a-follower-forwarded-to-the-leader-fixed)), so they work there too.
A browser that signed in on one node is signed in on every node, because all nodes sign the
session cookie with the same secret. A passkey sign-in may start on one node and end on
another. One thing stays with its node: a new client secret is shown once, by the node that made
it. If another node answers, the page opens without the secret; make another one.

**For a stopped node, use `hearth admin token`.** It mints on the host from a **stopped** node's
data directory, and on a cluster node it is limited:

- **A cluster node's data directory is refused.** The command writes a session and an audit
  record straight into the store, not through Raft, so they would exist on that node only, and
  the audit record would fork the system realm's replicated audit chain there.
- **`--sole-cluster-node` accepts it** for a node that is the cluster's **only** member, so
  the session and the audit record cannot fork. No recovery in these guides uses it: the
  [divergence recovery](./disaster-recovery.md#raft-divergence-and-split-brain) does not let
  wiped nodes rejoin one survivor (that is unsafe, G9); it rebuilds from a backup, so mint as
  the next bullet says.
- **A store restored for a rebuild** holds no `raft.db` yet, so the command accepts it: mint
  into it **before** copying it to every node and the token validates on all of them (the
  [purged-log upgrade](./upgrading.md#upgrading-a-cluster-whose-raft-logs-were-purged), step 4).

A **cold cluster with empty data directories** has no operator account yet. To hold a token
before the first start, seed one store as a single node (no `cluster:` section): finish the
first-boot setup at `/ui/setup`, verify the operator's email, stop the node, mint with
`hearth admin token` into that store, then copy it to every node before any node starts.
`jepsen/scripts/seed-store.sh` scripts these steps.

### Bootstrap Sequence

> **Start the lowest-ID node instead.** It initialises the cluster itself at
> start-up — see [G-1](#g-1--a-cold-cluster-could-not-be-bootstrapped-fixed). On
> empty data directories no node serves HTTP until a leader exists, so this
> endpoint is out of reach. On a seeded or restored store the nodes serve HTTP
> with no leader, so the endpoint is reachable; see the bullets under G-1 above.
> On a formed cluster it answers `409` (`tests/cluster_serve_admin_status.rs`).

Bootstrapping initializes the cluster's initial membership and generates its cluster ID. Only the **designated initialiser**, the lowest node ID in `cluster.peers`, may do it: on any other node the endpoint answers `409` and writes nothing, because two initialisers would each generate their own cluster ID and refuse each other's RPCs for ever. On an initialised node it answers `409` and writes nothing either. If the lowest-ID node cannot start on a cold cluster, remove it from `cluster.peers` on every node before any node is initialised; the next-lowest node then initialises.

> **`cluster.peers` seeds the first membership only.** Bootstrapping sets the membership from it once. After that the membership lives in `raft.db`, so editing `peers` and restarting, even every node at once, does not change it. Change it with [`hearth cluster members`](#changing-the-membership-hearth-cluster-members).

1. Start all nodes: `hearth serve -c hearth-N.yaml`
2. Wait until all nodes are listening (check logs for `"Raft peer gRPC server starting (mTLS)"`).
3. Call the bootstrap endpoint on the lowest-ID node:

> **System-realm token required.** Cluster admin endpoints are gated to the system realm
> (the nil UUID). Your admin token must carry `X-Realm-ID: 00000000-0000-0000-0000-000000000000`.
> See [System-realm tokens](#system-realm-tokens): on a cold cluster with empty data directories
> no operator account exists yet, so there is no token to call this endpoint with — the
> lowest-ID node initialises the cluster itself ([G-1](#g-1--a-cold-cluster-could-not-be-bootstrapped-fixed)).

```bash
curl -s --cacert /etc/hearth/certs/https-ca.crt -X POST https://10.0.0.1:8420/admin/cluster/bootstrap \
  -H "Authorization: Bearer <system-admin-token>" \
  -H "X-Realm-ID: 00000000-0000-0000-0000-000000000000"
```

**Expected response (`200 OK`):**

```json
{
  "node_id": 1,
  "term": 1,
  "leader_id": 1
}
```

**Error responses:**
- `409 Conflict` — this node is initialised already (safe to ignore on retry), or it is not the lowest node ID in `cluster.peers` (the body names the node that is), or a peer is not confirmed to hold the same data as this node (the body names the peer)
- `503 Service Unavailable` — server is running in single-node mode (no `cluster:` config)

---

### Write Routing

**Any node accepts writes.** A follower forwards each write to the leader over the peer mTLS
channel and answers once the write is committed and applied on the follower itself
([H-3](#h-3--writes-to-a-follower-forwarded-to-the-leader-fixed)), so a load balancer needs no
leader awareness and a client reads its own write on the node it wrote to. A forwarded write
costs one extra peer round trip; routing writes to the leader avoids it.

Reads may be up to `cluster.read_lag_threshold_ms` stale on any node other than the one you wrote
to. See [CONSISTENCY.md](../dev/CONSISTENCY.md) §3 and
[Reads on a node out of contact](#reads-on-a-node-out-of-contact). A write whose forwarded outcome
is unknown (the leader died mid-call) fails with `503` / `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`
rather than being retried — re-read before retrying it.

---

### Quorum and Failure Tolerance

| Cluster size | Fault tolerance |
|:---:|:---:|
| 1 | 0 (single-node mode, no Raft) |
| 3 | 1 node failure |
| 5 | 2 node failures |

A majority (quorum) of nodes must be reachable for writes to succeed.

**When the leader fails**, the others elect a new one after 4.5 to 6 s. Until then writes wait, and
reads are refused once `cluster.read_lag_threshold_ms` has passed. **A node that was cut off, frozen
or restarted comes back without an election**: a node starts one only after a majority of the voters
has answered that it has no leader either, so the leader stays and nobody notices.

**If a node fails permanently:** replace it by a new node ID ([Replace a dead voter](#replace-a-dead-voter)). Removing it from `peers` does not remove it from the cluster. Never start a node under the failed node's ID on an empty data directory: it has forgotten its Raft vote ([CONSISTENCY.md](../dev/CONSISTENCY.md) G9).

A membership change needs a leader and a quorum. A cluster that has lost its quorum cannot change its membership: recover from a backup. Run one node from it, or rebuild the whole cluster from it with the [upgrading guide's rebuild procedure](./upgrading.md#cluster-purged-log-upgrade).

---

### Cluster Status

Needs a system-realm token — see [System-realm tokens](#system-realm-tokens).

```bash
curl -s --cacert /etc/hearth/certs/https-ca.crt https://10.0.0.1:8420/admin/cluster/status \
  -H "Authorization: Bearer <system-admin-token>" \
  -H "X-Realm-ID: 00000000-0000-0000-0000-000000000000"
```

`role` is one of `"leader"`, `"follower"`, `"candidate"`, `"learner"`, or `"unknown"`. `is_healthy` reflects whether the peer appears in the leader's replication map. `peers_drift` is `true` when this node's `cluster.peers` names other voters than its Raft membership (see [`cluster.peers` after a membership change](#clusterpeers-after-a-membership-change)). `settings_not_ready` and `settings_differ` name the settings that differ from the other nodes (see [Settings that every node must share](#settings-that-every-node-must-share)).

**Watch the cluster on `/metrics`.** Each node exports its own view, updated every 250 ms, or about every 2 s while it has no leader:

| Metric | Alert when |
|---|---|
| `hearth_cluster_has_leader` | it is `0` on a node for more than 10 s: that node takes no writes, and soon no reads |
| `hearth_cluster_is_leader` | its sum over all nodes is not `1` for more than 10 s |
| `hearth_cluster_silent_voters` | it is above `0` on the leader for more than a minute: a voter is down or cut off |
| `hearth_cluster_last_log_index` − `hearth_cluster_applied_index` | it grows: the node applies the log more slowly than it arrives. Compare `hearth_cluster_applied_index` with the leader's to see how far a follower is behind |
| `hearth_cluster_term` | it rises often: each new term is an election |

`hearth_cluster_voters` is the number of voters in the membership the node knows.

**Alert on `hearth_control_epoch_bumps_owed` staying above 0.** A control — a token or session
revocation, a DPoP key block, a realm status change, a user deletion — is applied on the node that
served it and announced to the others by bumping the replicated control epoch. When a bump cannot
be persisted (for example a leader change between the control's write and its bump, or while Raft
has no leader) the control still binds on the serving node and the admin call still succeeds; the
failed bump is logged at `ERROR`, counted in `hearth_control_epoch_bump_failures_total`, and
recorded as **owed**. What happens next depends on why it failed:

- **The node is still the leader** (a write timeout, a storage fault): a background thread on that
  node retries the owed bump with backoff (100 ms doubling to 5 s) until it succeeds, and every
  other node then reloads.
- **Leadership moved** (the node is now a follower): the retry is forwarded to the new leader like
  any follower write and succeeds there. In addition, **every node that becomes the Raft leader
  bumps the control epoch once**. The control's row was committed before that bump in the new
  leader's log, so every node, the new leader included, reloads and enforces it — which also
  covers a bump owed while **no leader could be reached**: that one is refused as
  `raft: not the leader` and dropped (logged once at `INFO`), and the gauge returns to 0.

`hearth_control_epoch_bumps_owed` is the number of controls still waiting, summed over the
process. **Alert when it stays above 0 for more than a minute**: the node that owes the bump still
believes it is the leader but cannot commit (it lost its quorum, or storage is failing), and until
it succeeds or steps down the other nodes enforce stale controls. Check `/admin/cluster/status` on
that node; if another node has been elected, step the stuck node down or restart it. Any election
— including the one that follows restarting the stuck leader — makes every node reload, and so does
the next control asserted anywhere. The owed count lives in memory: a node that stops while owing
loses the count, and the election that follows covers it. A control-epoch row that does not decode
is repaired by the state machine on the next bump (every node the same way).

---

### Changing the membership (`hearth cluster members`)

`hearth cluster members` changes the members of a running cluster through the
`/admin/cluster/members` routes. Call any member: a follower forwards a change
to the leader. Membership changes are new and, like the rest of cluster mode,
experimental. [C-6](#c-6--cluster-membership-could-not-change-after-bootstrap-fixed)
above sums up the rules the leader enforces.

Every subcommand takes the same three options:

| Option | Meaning |
|---|---|
| `--url` | Base URL of any member's HTTP API, such as `https://10.0.0.1:8420`. It must be `https://`, or `http://` on the same host (`http://127.0.0.1:8420` on a member behind a TLS-terminating proxy): the token must not cross a network in clear. |
| `--token-env` | Name of the environment variable that holds a system-realm token with `hearth.admin` (see [System-realm tokens](#system-realm-tokens)). The command reads the token from it and never prints it. |
| `--ca-cert` | Optional. PEM file of the CA that signed the members' HTTPS certificates (`server.tls_cert_path`). Without it, the Mozilla root CAs are trusted. |

| Subcommand | What it does |
|---|---|
| `list` | Shows the leader, each voter and learner with its address, matched log index, lag and last contact, whether a voter change is joint, the retired node IDs, and `peers_drift` of the member that answered. |
| `add --node-id <id> --address <host:port> [--add-wait 5m]` | Adds a node as a learner. It then catches up from the leader. |
| `promote --node-id <id> [--wait 10m]` | Makes a learner a voter once it has caught up. |
| `remove --node-id <id>` | Removes a voter or a learner and retires its node ID. |
| `replace --dead <id> --new <id> --address <host:port> [--add-wait 5m] [--wait 10m]` | Adds the new node as a learner unless it is one already, waits until it has caught up, and replaces the dead voter by it in one joint change. The dead node's ID is retired. |

`promote` and `replace` wait while the leader answers that the learner has not
caught up (`HEARTH_CLUSTER_LEARNER_NOT_READY` with reason `not_caught_up`). They
print the learner's lag every 5 s and give up after `--wait` (`<n>s`, `<n>m` or
`<n>h`). Any other reason (`wrong_node_id`, `wrong_cluster`, `build_mismatch`,
`kek_mismatch`) ends the wait at once: time does not fix it.

`add`, and the add step of `replace`, send the add again every 5 s for up to
`--add-wait` (default `5m`) while it answers `503` `HEARTH_CLUSTER_UNAVAILABLE`,
with one line per retry. Before an add, a leader whose Raft log was never
purged builds a snapshot for the new learner. On a large store that takes
longer than the add's bound, `cluster.write_timeout_ms` (about 44 s for 1M
users), and until it is built the add answers `HEARTH_CLUSTER_UNAVAILABLE` with
nothing changed. Other refusals are not retried.

The leader refuses a change that would break a rule, and the command prints
the code and message and exits `1`:

```text
refused (HTTP 409): HEARTH_CLUSTER_TOO_FEW_VOTERS: the change would leave fewer voters than now, and fewer than 3
```

| Exit code | Meaning |
|:---:|---|
| `0` | Done. A change that already held is done too: every call is idempotent on its target state. |
| `1` | Refused, or the member could not be reached: the refused change was not made. A `replace` that stops waiting leaves the new node a learner. |
| `2` | A local error before any call: no token in the variable, a bad `--url` or `--ca-cert`. |
| `3` | The outcome is unknown: the leader proposed the change but did not see it commit (`HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN`), or no answer came back. Run the `list` command the message names. If the change is not there, run the same command again. |

One change runs at a time (`HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS`). After every
change, update `cluster.peers` on every node to name the other voters (see
[`cluster.peers` after a membership change](#clusterpeers-after-a-membership-change)).

#### Add a node

1. Issue the node's peer certificate with its peer address and
   `urn:hearth:node:<id>` in the SAN (see
   [Generating Certificates](#generating-certificates)). Use a node ID that
   was never a member: a retired ID is refused (`HEARTH_CLUSTER_NODE_ID_USED`).
2. Give it an empty data directory, or a copy of the store the cluster started
   from without `raft.db`, and a configuration with `cluster.join_existing: true` (see
   [Joining a running cluster](#joining-a-running-cluster-clusterjoin_existing)).
   Give it the cluster's `HEARTH_MASTER_KEY` and key-encryption key (see
   [Prerequisites](#prerequisites)). With another key-encryption key,
   `promote` is refused with `kek_mismatch`. Start it. It logs the `add` command that adds it.
3. Add it, and promote it once it has caught up. Do this at a low write rate:
   under more writes than its disk takes ([P-1](#p-1--the-write-rate-depends-on-the-disk)) a
   learner falls behind, and `promote` waits.

   ```bash
   export SYSTEM_TOKEN=...   # a system-realm hearth.admin token
   hearth cluster members add --node-id 4 --address 10.0.0.4:8421 \
     --url https://10.0.0.1:8420 --token-env SYSTEM_TOKEN --ca-cert /etc/hearth/certs/https-ca.crt
   hearth cluster members promote --node-id 4 \
     --url https://10.0.0.1:8420 --token-env SYSTEM_TOKEN --ca-cert /etc/hearth/certs/https-ca.crt
   ```

   Until it is promoted, the node's `/readyz` answers `503` with
   `"cluster": "learner"`, so a load balancer keeps it out.
4. Update `cluster.peers` on every node.

#### Replace a dead voter

A dead voter still counts towards the quorum: in a 3-voter cluster with one
dead voter, one more failure stops all writes. Replace it with a **new** node
ID on a fresh data directory. Never restart the dead node's ID on an empty
data directory: it has forgotten its vote (G9).

1. Prepare and start the new node as in steps 1 and 2 of
   [Add a node](#add-a-node).
2. Replace the dead voter:

   ```bash
   hearth cluster members replace --dead 3 --new 4 --address 10.0.0.4:8421 \
     --url https://10.0.0.1:8420 --token-env SYSTEM_TOKEN --ca-cert /etc/hearth/certs/https-ca.crt
   ```

   ```text
   Adding node 4 as a learner at 10.0.0.4:8421.
   Node 4 is a learner. Replacing node 3 by node 4 once node 4 has caught up (waiting up to 600 s).
   Waiting for node 4 to catch up: not matched yet (0 s of 600 s).
   Node 3 is replaced by node 4. Node ID 3 is retired: never reuse it or the data directory of node 3.
   Leader: node 1
   NODE  ROLE   ADDRESS        MATCHED  LAG  LAST CONTACT
   1     voter  10.0.0.1:8421  130      0    0 ms
   2     voter  10.0.0.2:8421  130      0    174 ms
   4     voter  10.0.0.4:8421  130      0    161 ms
   Joint: no
   Retired node IDs: 3
   Peers drift on the answering node: yes
   ```

   If the command stops waiting (exit `1`, `did not catch up`), node 4 stays a
   learner: run the same command again. It does not add node 4 twice.
3. Update `cluster.peers` on every node. A node reads the file at start, so
   it reports `peers_drift: true` until its next restart.
4. If node 3's machine comes back, its peers tell it that it was removed: it
   stops voting, and its `/readyz` answers `503` with `"cluster": "removed"`.
   Decommission it, and never reuse its data directory.

To move a live voter to another address, follow the same steps: a node keeps
its address for life. The replaced node learns that it was removed. Then stop
it. The leader cannot be replaced (`HEARTH_CLUSTER_TARGET_IS_LEADER`): step it
down first (see [Graceful Shutdown](#graceful-shutdown)).

#### Remove a node

```bash
hearth cluster members remove --node-id 5 \
  --url https://10.0.0.1:8420 --token-env SYSTEM_TOKEN --ca-cert /etc/hearth/certs/https-ca.crt
```

* The leader cannot be removed (`HEARTH_CLUSTER_TARGET_IS_LEADER`). Step it
  down first (see [Graceful Shutdown](#graceful-shutdown)).
* A cluster does not shrink below 3 voters (`HEARTH_CLUSTER_TOO_FEW_VOTERS`):
  replace a dead voter of a 3-voter cluster instead.
* A removal that would leave no majority among the voters in contact with the
  leader is refused (`HEARTH_CLUSTER_NO_QUORUM_AFTER_CHANGE`).

The removed node stops voting and campaigning, and its `/readyz` answers `503`
with `"cluster": "removed"`, also after a restart. Stop it, and update
`cluster.peers` on the other nodes. Its node ID is retired for the life of the
cluster.

To cut off a node that you no longer trust, stop its process or its network
first. The removal alone leaves a short window: the removed node gets no more
revocations, but it answers until its last contact is
`cluster.read_lag_threshold_ms` old (1.25 s by default).

---

### Graceful Shutdown

Stop a node with `SIGTERM`, as `systemctl stop hearth` does. **A leader hands over first**: it asks a
follower that holds the whole log to take over, and keeps serving and answering its peers until
that follower leads. Reads go on. Writes, sign-ins included, wait for the new leader and are sent
to it, in general for less than a second. A probe of `/readyz` in that moment can answer `503` with
`no_leader`. Then the node drains its requests and stops.

The hand-over takes at most 5 s, and at most half of `operational.shutdown_timeout_secs`. When no
follower takes over in that time, for example because the other voters are down, the node logs
`this node stops as the leader` at `WARN` and stops. The others then elect a leader 4.5 to 6 s after
they last heard from it.

To move the leadership without stopping the node, call:

```bash
curl -s --cacert /etc/hearth/certs/https-ca.crt -X POST https://10.0.0.1:8420/admin/cluster/transfer-leadership \
  -H "Authorization: Bearer <system-admin-token>" \
  -H "X-Realm-ID: 00000000-0000-0000-0000-000000000000"
# => {"new_leader_id": 2, "exact_target": false}
```

> **This is a step-down, not a targeted transfer.** You cannot choose the new
> leader: openraft 0.9.25, the version Hearth pins, has no API for it. A request
> body that names a `target_node_id` is therefore **refused with `422`** and
> nothing changes. Send no body (or `{}`) and read `new_leader_id` to find out
> which voter won the election. Any other field in the body is refused with
> `400`, so a misspelled target (`targetNodeId`, `target`) is never silently
> dropped. `exact_target` is **deprecated** and always `false`; it stays in
> the response for older clients.

> The call returns once a different node has won and this node has accepted that
> it no longer leads, or fails after 20 s. A second call meanwhile is refused
> with `409`. When the call fails or its client goes away, the node stays the
> leader and takes writes again.

---

### Backups

Take backups from the **leader**, and only while its `/readyz` answers `200`. A follower's archive can miss the last `cluster.read_lag_threshold_ms` of writes and revocations, and nothing tells you. A node out of contact refuses the admin token with `503` ([CONSISTENCY.md](../dev/CONSISTENCY.md) V2).

See the [Backup and Restore Guide](./backup.md#cluster-deployments) for the full procedure.
