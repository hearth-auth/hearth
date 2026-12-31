# Disaster Recovery Guide

**Audience:** operators responding to or preparing for a catastrophic Hearth failure — corrupted storage, signing-key compromise, Raft split-brain, or full data loss.
**Goal:** Identify the failure shape, execute the correct recovery procedure, and validate functional parity before restoring traffic.
**Time to complete:** Minutes for WAL auto-recovery; 30–90 min for a full restore depending on dataset size. See [RTO and RPO estimation](#rto-and-rpo-estimation) for sizing guidance.

This guide is the operator runbook for recovering a Hearth deployment from
catastrophic events: corrupted SST files, torn WAL writes, Raft log
divergence, signing-key compromise, and full data-loss restore. It
complements the [Backup and Restore Guide](./backup.md) (which covers the
happy-path archive lifecycle) and the [Clustering Guide](./clustering.md)
(which covers normal multi-node operation).

If you are reading this during an active incident, jump straight to the
matching section, then return to the **Test-restore drill** at the end of
the guide once the incident is closed.

| Symptom | Section |
|---|---|
| `ERROR storage: ChecksumMismatch` on startup, single SST file affected | [SST corruption recovery](#sst-corruption-recovery) |
| `WARN storage: WAL replay: CRC mismatch with trailing data` on startup | [WAL torn-write recovery](#wal-torn-write-recovery) |
| `'…/hearth.keys' is missing or cut short` on startup | [Missing or cut key file](#missing-or-cut-key-file) |
| `a hearth backup restore that did not finish` on startup | [Backup guide, `hearth backup restore`](./backup.md#hearth-backup-restore) |
| `the files of data directory '…' are not the ones the store wrote last` | [Missing or replaced store file](#missing-or-replaced-store-file) |
| `ERROR storage: data directory '…' is already locked by another process` | [Data directory already locked](#data-directory-already-locked) |
| `ERROR storage: torn Raft snapshot restore detected: marker file '…'` | [Torn Raft snapshot restore](#torn-raft-snapshot-restore) |
| Cluster will not elect a leader / followers refuse to join | [Raft divergence and split-brain](#raft-divergence-and-split-brain) |
| Suspected leak of a realm's signing key | [Post-incident signing-key rotation](#post-incident-signing-key-rotation) |
| No administrator can sign in to the console | [No administrator can sign in](#no-administrator-can-sign-in) |
| Whole node lost — restoring from backup | [Full-restore procedure](#full-restore-procedure) |
| Planning capacity: how long will recovery take? | [RTO and RPO estimation](#rto-and-rpo-estimation) |
| Verifying backups are actually restorable | [Test-restore drill checklist](#test-restore-drill-checklist) |

---

## Recovery invariants

Three invariants hold across every procedure in this guide. If you find
yourself about to break one, stop and escalate before continuing.

1. **Single writer.** Hearth must not be running against the data directory
   you are recovering. Stop the server (`systemctl stop hearth` or
   equivalent) before any manual file manipulation. Hearth holds an
   OS-level advisory `flock` on `{data_dir}/LOCK` — if the file is
   present and locked, the process is still running. Confirm it is released
   before proceeding:
   ```bash
   flock --nonblock /var/lib/hearth/data/LOCK echo "lock is free" \
     || echo "LOCK is held — process still running"
   ```
   A second process opening the same `storage.data_dir` is rejected at
   startup with `ERROR storage: data directory '…' is already locked`
   rather than silently causing WAL corruption.

2. **Snapshot before mutation.** Always copy the data directory to a
   parallel path (`cp -a data data.pre-recovery.$(date +%s)`) before
   touching it. Hearth's on-disk format is forgiving but recovery steps
   that delete files (e.g. truncating a corrupt SST) cannot be undone.

3. **Signing-key continuity.** Restores preserve the realm's Ed25519
   signing key by design (see HEA-745). Every issued JWT keeps validating
   after restore. If you intentionally need a fresh key — for example after
   suspected key leak — do this explicitly with
   [`hearth realm rotate-signing-key`](#post-incident-signing-key-rotation),
   never by deleting the archive's `signing_key.json`.

4. **Keys in the environment.** `hearth backup create`, `restore` and
   `verify` need the same `HEARTH_MASTER_KEY`, `HEARTH_KEK` and
   `HEARTH_BACKUP_PASSPHRASE` as the server that made the data or the archive.
   Load them (for example from `/etc/hearth/hearth.env`) before you run the
   commands below.

---

## SST corruption recovery

### Failure shape

On startup, Hearth opens every SST file in the data directory and verifies the
CRC32 of its decrypted contents. Damage stops the start with an error that names the file, such as:

```
error: cryptographic error: SST file 000042.sst cannot be read: a block is damaged, or was written with another key
```

This usually indicates one of:

- Disk-level bit rot (most common on consumer-grade SSDs without
  end-to-end ECC).
- Filesystem corruption from an unclean shutdown without `data=ordered` /
  journaling, or a kernel panic during fsync.
- A botched manual file copy that lost bytes (e.g. `cp` over NFS without
  `--checksum`).

### Recovery steps

1. **Stop the server and snapshot.**

   ```bash
   systemctl stop hearth
   cp -a /var/lib/hearth/data /var/lib/hearth/data.pre-recovery.$(date +%s)
   ```

2. **Identify the affected SST.** The error names it. It is in the data
   directory, for example `/var/lib/hearth/data/000042.sst`.

3. **Restore the affected SST from backup.** Hearth SSTs are immutable
   once written, so the bytes in your last `.hearth-backup` archive are
   authoritative for any key range that was already flushed to that SST at
   backup time:

   Restore into a **fresh** data directory, then cut over. Restore refuses to
   replace a realm that is already present (audit 2026-08-28 §3 B3), so
   restoring on top of the damaged directory will not work — and the
   `--mode overwrite` this step used to prescribe is what destroyed the realm
   in 975 of 1,160 recorded runs.

   ```bash
   # Restore the entire realm that owns the corrupt SST into a new directory.
   # Use --realm if you know which realm's data is in the file (one SST
   # may contain entries from multiple realms — restoring all realms is
   # always safe).
   systemctl stop hearth

   hearth backup restore \
     --input /backups/latest.hearth-backup \
     --config /etc/hearth/hearth.yaml \
     --data-dir /var/lib/hearth/data-restored
   chown -R hearth:hearth /var/lib/hearth/data-restored   # the user that runs the service

   # Cut over only after the restore reports success.
   mv /var/lib/hearth/data /var/lib/hearth/data.corrupt.$(date -u +%Y%m%dT%H%M%SZ)
   mv /var/lib/hearth/data-restored /var/lib/hearth/data

   systemctl start hearth
   ```

4. **If no backup is available**, you must accept the data loss in the
   corrupted SST and let Hearth scan the remaining tiers to converge.
   Move the corrupt file aside, remove its line from `MANIFEST`, and restart.
   For the file `000012.sst`:

   ```bash
   mv /var/lib/hearth/data/000012.sst /var/lib/hearth/data.pre-recovery.<timestamp>/
   sed -i '/^sst 12 /d' /var/lib/hearth/data/MANIFEST

   systemctl start hearth
   ```

   The deletions that lived in that file are gone too, so a deleted user or a
   removed role can come back. Check the users and roles after the start.

   Any keys whose only durable copy lived in that SST are gone. The
   prefix scans that converge cleanly without the file are: any key range
   whose newer values were re-written by subsequent operations (these
   land in later SSTs), and any key range that lives entirely in the WAL
   or memtable. Realm registry keys (`realm:id:`, `realm:name:`,
   `realm:key:`) are typically small enough that the system-realm SST
   holds the whole index — if that SST is the corrupt one, restore from
   backup is mandatory.

5. **Verify** by running a checksum scan on the now-clean data dir. The
   server must be stopped for it:

   ```bash
   systemctl stop hearth
   hearth backup create --config /etc/hearth/hearth.yaml --data-dir /var/lib/hearth/data \
     --output /tmp/post-recovery.hearth-backup
   hearth backup verify --input /tmp/post-recovery.hearth-backup
   rm /tmp/post-recovery.hearth-backup
   chown -R hearth:hearth /var/lib/hearth/data   # the user that runs the service
   systemctl start hearth
   ```

   This archive is a checksum scan, not a restore point: it is unsigned, so
   `hearth backup restore` refuses it outside dev mode. If you want a
   post-recovery restore point, take a signed one into your backup directory
   (`hearth backup create --sign-key /etc/hearth/backup-signing.pem --output
   /backups/…`) — see [Signed archives](./backup.md#signed-archives).

---

## Missing or replaced store file

### Failure shape

The file `MANIFEST` in the data directory lists the files of the store: the
write-ahead log (`hearth.wal`) and each SST, with a fingerprint. At startup
Hearth compares the directory with this list. It refuses to start when a listed
file is missing, or is another file than the one it wrote:

```
the files of data directory '/var/lib/hearth/data' are not the ones the store wrote last:
000012.sst is missing. Refusing to start, because deleted data could come back or acknowledged
writes could be missing.
```

The usual cause is an incomplete copy of the data directory, a copy taken while
Hearth was running, or a file from an older copy.

The message can also name `MANIFEST` itself (`the MANIFEST file is missing`,
`cannot be used`), or say that `FORMAT says store format 6, but there is a MANIFEST
file`. The last one means that an old `FORMAT` file, or a whole older copy, was put
into a directory that Hearth had already upgraded.

An SST that is not in `MANIFEST` does not stop the start. Hearth does not read
it and logs a warning with its name.

### Recovery steps

1. **Stop the server** and keep a copy of the directory as it is.
2. **Put the right file back** from the place the directory was copied from. Copy
   the whole directory, `MANIFEST` included, while Hearth is stopped. Do not mix
   files from two copies.
3. **If the file is lost,** restore a backup into a new data directory. See
   [Full-restore procedure](#full-restore-procedure).
4. **If there is no backup,** accept the loss: remove the line of the missing file
   from `MANIFEST` (`sst 12 …` for `000012.sst`, `wal …` for `hearth.wal`) and
   start. Writes and deletions that were only in that file are gone, so a deleted
   user or a removed role can come back. Check the users and roles after the start.

**A lost or damaged `MANIFEST` cannot be made again.** The SSTs do not say in which
order they are read, so a list made by hand can bring back old values and deleted
records. Put back the `MANIFEST` of the same copy as the other files, or restore a
backup into a new data directory. Do not set `FORMAT` back to 6 to make Hearth build
the list again: it would take a wrong order without a message.

---

## WAL torn-write recovery

### Failure shape

After an unclean shutdown (power loss, OOM kill, `kill -9` during a flush)
you may see:

```
WARN storage: WAL replay: CRC mismatch with trailing data but no surviving
              records — truncating to last good record. After a crash or a
              power loss this is normal and no acknowledged write is lost.
              Without one, the disk damaged the end of the log and
              acknowledged writes can be missing
```

This is **handled automatically**: Hearth's WAL reader stops at the first CRC failure and truncates
everything after the last fully-verified record. Operators do not
intervene for the normal torn-write case.

A power loss can also leave a run of zero bytes at the end of the WAL. Hearth
drops it in the same way.

### When Hearth refuses to start

If complete records follow the damaged part, the damage is not a torn tail:

```
WAL segment is corrupt at byte offset N, but valid records follow it
```

Hearth stops, whatever the length of the damaged part, and leaves the file as it
is, because truncation would discard acknowledged writes. Copy the data directory
first, then restore the latest backup.

### When operator action is required

- **There was no crash and no power loss before this start.** Then the disk, or
  a person, changed the end of the log, and acknowledged writes can be missing.
  Hearth cannot tell the two cases apart. Compare with the last backup, and
  check the disk.

- **The warning persists across multiple restarts.** This indicates the
  WAL contains a record with a valid CRC followed by a corrupt one — i.e.
  the storage stack is producing torn writes mid-record, not just at the
  tail. Stop using the underlying disk, copy the data directory to known-
  good storage, and restart.

- **You need to know what was lost.** After a crash, the records discarded by truncation
  are exactly those whose response to the client had not yet been sent —
  by the at-least-once delivery contract, any client that received `200
  OK` saw its write durable. If you must reconcile, replay the request
  log of the upstream component (load balancer, reverse proxy) for the
  uncertain window.

- **Replication-driven divergence (cluster mode).** A follower may
  legitimately discard tail records that conflict with the leader. The
  Raft log replay supersedes the local WAL in that case — no operator
  action needed.

### Partial WAL header

A WAL segment starts with an 82-byte header: a 4-byte `HWAL` magic, a 2-byte
format version, and a 76-byte encryption header. Hearth writes it in one call,
when it creates a segment and again each time it rotates one. A write fault at
that moment (a full disk, a failing device) can still leave the header short.

You see this at startup:

```
WARN storage: WAL recovery: header is incomplete (write fault or power
              loss during segment creation or rotation) —
              re-initialising an empty segment; no record can be lost
              because the record region starts at byte 82
```

This is **handled automatically**, and it loses nothing. Records begin at byte
82, and the shortest record is 24 bytes, so a segment of 81 bytes or fewer holds
no record at all. The same is true of a segment of exactly 82 zero bytes, which a
power loss can leave. Hearth re-initialises it as an empty segment and starts.

If the fault happened during a *rotation*, the writes that segment held were
already flushed to an SST before the truncation, so they are still on disk.
Hearth also fences the WAL at that point, so every write after the fault is
refused rather than acknowledged:

```
ERROR storage: WAL rotation failed after the segment was truncated;
               the next start re-initialises the segment
```

**When operator action is required.** If the warning returns on every restart,
the device is rejecting writes. Stop writing to it, copy the data directory to
known-good storage, and restart there. There is no manual repair command: do
**not** hand-edit or delete a WAL segment that is 82 bytes or longer, because
that one does hold records.

---

## Missing or cut key file

`hearth.keys` holds the key of the store's files, wrapped with
`HEARTH_MASTER_KEY`. When it is missing or cut short, and the directory holds a
log or SST files, Hearth refuses to start and changes nothing:

```
'/var/lib/hearth/data/hearth.keys' is missing or cut short, and
'/var/lib/hearth/data/hearth.wal' cannot be read without the key in it.
```

Put `hearth.keys` back from a copy of **this** data directory; the file of
another node or of another directory does not fit, nor does a copy from before the last
[rotation of the master key](./config-migration.md#host-key-master-key-rotation). Without such a copy the
files cannot be read. Restore a backup into a new directory: an archive does
not need `hearth.keys`.

---

## WAL write fence

### Failure shape

A write fault in the WAL fences it. So does a panic in the server while it
writes the log, the memtable, an SST or the realm key file, because the data may
then be half written. A fenced node serves reads normally and
refuses **every** write, because bytes written after a torn record are discarded
on replay: acknowledging them would acknowledge data that recovery throws away.
Writes that were already waiting when the fault happened are refused too. The node
also stops flushing its memtable, on shutdown too, because the memtable holds the
refused writes. The log then says `memtable flush on shutdown failed; the WAL still
holds every acknowledged write`, which is expected.

You see this once, when it engages:

```
ERROR storage: WAL write fence engaged — every subsequent write is refused
               for the life of this process; restart to clear it, and
               free space first if the disk is full.
               /readyz reports not-ready.
```

`reason` names the fault that engaged it: `group_commit_write_fault`,
`rotation_write_fault`, `write_rollback_failed`,
`record_counter_unreleasable`, `panic_in_log_write`, `panic_in_memtable_write`,
or `panic_in_flush`.

### How to detect it

| Signal | What you see |
|--------|--------------|
| `/readyz` | `503`, body `{"status":"not_ready","storage":"write_fenced"}` |
| `/metrics` | `hearth_wal_write_fenced{reason="..."} 1` |
| Logs | the `ERROR storage: WAL write fence engaged` line above |

The metric time series is **absent** during normal operation. Its presence on a
live scrape means that node accepts no writes. Alert on presence, not on value:

```yaml
- alert: HearthWalWriteFenced
  expr: hearth_wal_write_fenced == 1
  for: 0m
  labels:
    severity: critical
  annotations:
    summary: "Hearth node {{ $labels.instance }} refuses all writes (WAL fenced)"
```

### Recovery

**A fence is permanent for the life of the process.** Restart Hearth to clear
it. In a cluster, `/readyz` already removed the node from the load balancer, so
a restart is not a further outage.

Until that restart, a read on this node can still return the row of the write that failed, although
its caller got an error. The restart reads the log again: a row that was written only in part is
gone, and a row that reached the disk in full can stay.

A fence that returns after the restart means the device is rejecting writes.
Follow **Partial WAL header** above: move the data directory to known-good
storage.

---

## Data disk almost full

### Failure shape

Hearth keeps a reserve on the volume of the data directory: the size of one WAL segment and one
memtable (`storage.wal_max_size_bytes` + `storage.memtable_flush_bytes`, 320 MiB with the defaults),
but at most a twentieth of the volume. When less than that is free, it refuses to store new data,
so that a full disk does not fence the WAL.

| Still works | Refused with `503` and `HEARTH_DISK_FULL` |
|---|---|
| Checking a token or a session, reading and listing | Signing in and refreshing a token, because both store a session or a token |
| Signing out; revoking a session, a token, a consent, a key | Creating a user, a client, a role or any other record |
| Disabling or deleting a user; suspending or deleting a realm | Other changes to a user, a realm or a setting, and a new password. If a password is known to somebody else, disable the account or end its sessions |
| Suspending, revoking or deleting an agent; archiving a client | Granting a role or a permission |
| Removing a role, a member, a passkey, a provider or a webhook; an update that only takes permissions, scopes or exchange clients away | |
| Audit retention, and the regular removal of expired sessions, codes and tokens | |

Flushing is never refused. A compaction writes a copy of the files that it merges. It is left out when the
copy does not fit, and it stops when half of the reserve is used. The log then says once
`SST files were not merged`.

Audit retention needs some space itself until the next compaction, so it stops earlier, when a quarter
of the reserve is used. The log then says `audit prune: prune failed` with the reason. The next run
goes on where it stopped once there is space again. If the log keeps saying this, give the volume
more space: compaction needs free space for its copy.

### How to detect it

| Signal | What you see |
|--------|--------------|
| `/readyz` | `200`, body `{"status":"ready","storage":"disk_full"}`. The node stays in the load balancer, because it still answers reads and sign-outs |
| `/metrics` | `hearth_storage_disk_full 1` |
| Logs | one `ERROR` line, `the volume of the data directory is almost full`, and one `INFO` line when there is space again |

### Recovery

Enlarge the volume, or delete files on it that do not belong to Hearth. **Do not delete a file in
the data directory.** Hearth looks at the free space again within a second or so and takes new data
without a restart.

Deleting users or other records does not free space at once: the space comes back with the next
compaction, and a compaction needs room for its output first. If the volume holds nothing but
Hearth, enlarge it.

Two limits:

- **A WAL that is already fenced stays fenced** ([WAL write fence](#wal-write-fence)). A disk that
  something else fills within a second can still get there. Free space, then restart.
- **In a cluster, the leader decides by its own disk.** A follower whose disk is almost full reports
  it in the same three places, but the cluster keeps writing to it. Watch the metric on every node.

---

## Data directory already locked

### Failure shape

Hearth refuses to start and prints:

```
ERROR storage: data directory '/var/lib/hearth/data' is already locked
               by another process; stop the running Hearth instance
               before starting a new one
```

This means an OS-level advisory `flock` on `{data_dir}/LOCK` is already held.
Two separate processes must never share a `storage.data_dir` — the second writer
would corrupt the WAL.

Common causes:

- A previous `hearth serve` process is still running (common after a failed
  `systemctl restart` or a direct `hearth serve` invocation that was
  backgrounded and forgotten).
- A Helm rollout used `strategy.type: RollingUpdate` instead of `Recreate`,
  so the new pod started before the old one terminated. The Helm chart sets
  `strategy.type: Recreate` by default to prevent this.
- Two manual invocations pointed at the same `--data-dir`.

### Recovery steps

1. **Find the process holding the lock:**

   ```bash
   flock --nonblock /var/lib/hearth/data/LOCK echo "free" \
     || echo "locked — finding owner"
   # If locked:
   lsof /var/lib/hearth/data/LOCK
   ```

2. **Stop it cleanly:**

   ```bash
   systemctl stop hearth
   # or: kill <pid>
   ```

3. **Confirm the lock is released**, then start Hearth again:

   ```bash
   flock --nonblock /var/lib/hearth/data/LOCK echo "lock is free"
   systemctl start hearth
   ```

The `LOCK` file itself is never deleted — its presence is expected. Only the `flock`
lease matters. Do not delete `LOCK`; it is recreated on startup but its absence
prevents the advisory lock from working on the next run.

---

## Torn Raft snapshot restore

### Failure shape

A cluster node stopped (crash, `kill -9`, power cut) during a Raft snapshot
install finishes the install itself at its next start, with no operator step
(#982). Its log shows:

```
WARN storage: a stopped process left a Raft snapshot restore torn; finishing it before the store opens
INFO cluster: finished a snapshot install that a stopped process left unfinished
```

This section is for the case where it cannot. Hearth then refuses to start
and prints one of:

```
ERROR storage: torn Raft snapshot restore detected: marker file
               '/var/lib/hearth/data/SNAPSHOT_RESTORE_IN_PROGRESS'
               (snapshot <id>) was left by a process stopped during a Raft
               snapshot install; start the node in cluster mode, which
               finishes the install from the snapshot file it received;
               do not delete the marker file
```

```
ERROR storage: torn Raft snapshot restore detected: marker file
               '/var/lib/hearth/data/SNAPSHOT_RESTORE_IN_PROGRESS'
               (snapshot <id>) was left by a process stopped during a Raft
               snapshot install, and the install cannot be finished at
               start-up: no whole file of snapshot <id> is in
               /var/lib/hearth/data/raft-snapshots/; do not delete the
               marker file or wipe the data directory; see "Torn Raft
               snapshot restore" in docs/guides/disaster-recovery.md
```

### Why this happens

Hearth's Raft snapshot install is a two-phase operation:

- **Phase 1** — delete all realm keys from the local data directory.
- **Phase 2** — replay the leader's snapshot data into the now-empty directory.

The snapshot itself is a file the node received into `{data_dir}/raft-snapshots/`
and checked whole before Phase 1. Files there are rebuilt or received again as needed:
the directory needs no backup, and at startup the node removes files it cannot use,
after it has finished any install that needs one.

Before Phase 1 begins, the engine writes `{data_dir}/SNAPSHOT_RESTORE_IN_PROGRESS`
durably to disk. After Phase 2 completes and the snapshot file is kept, the marker
is removed. If the node stops in between, the marker remains and the data
directory holds a partial (empty or mixed) state. Hearth never serves reads from
this state. A node started in cluster mode runs both phases again from the
received snapshot file, then removes the marker and starts. Only if that file is
gone or damaged (a disk fault, or a power cut before the file's directory entry
reached the disk) does the node refuse to start.

### Recovery

**The first message** (start the node in cluster mode): the data directory was
opened by something that does not finish a snapshot install, such as
`hearth serve` without the node's `cluster:` configuration, or an offline
command. Start the node with its usual cluster configuration.

**Do not delete the marker file.** Without it the node opens a store that holds
part of one state and part of another, and with a purged Raft log it is refused
anyway (`this node's Raft log is purged through index N but its data directory
holds no persisted applied state …`).

**The second message** (the install cannot be finished):

There is no safe way to bring this one node back. **Do not wipe its data
directory and start it empty.** The data directory holds `raft.db`, and a
node that starts empty under its old node ID has forgotten its Raft vote.
Raft's safety proof does not allow for that, and the node with the lowest
ID also starts a cluster of its own
([CONSISTENCY.md](https://github.com/hearth-auth/hearth/blob/main/docs/dev/CONSISTENCY.md) G9).

If the other nodes still have a leader, replace this node by a new node ID
(Clustering Guide, [Replace a dead voter](./clustering.md#replace-a-dead-voter)).
If the cluster has no leader, recover from a backup instead:

1. Stop every node.
2. Rebuild the cluster from your most recent signed backup with the
   upgrading guide's [rebuild procedure](./upgrading.md#cluster-purged-log-upgrade):
   restore once into one empty data directory and copy that directory to
   every node before the new cluster first starts. Or restore the backup
   onto one node and run it as a single node, which is the supported
   deployment shape.

Writes made after that backup are lost (see [RPO](#recovery-point-objective-rpo--how-much-data-you-can-lose)).

> **Do not restore a backup into this one node** while the other nodes run:
> the backup is older than what the leader already applied, and a node
> restored on its own diverges from its peers.

---

## Raft divergence and split-brain

> **Cluster mode is experimental and not supported for production**
> ([Clustering Guide](./clustering.md)). The supported deployment is one
> node with tested backups. This section tells you how to get back to a
> known state from a cluster that diverged. It does not repair the cluster
> in place: Hearth has no operation that does.

### Failure shape

Symptoms in a multi-node cluster:

- `GET /admin/cluster/status` shows no node with `"role":"leader"` for
  longer than a few election rounds, or two nodes that each report
  `"role":"leader"`.
- Followers log `term mismatch` or `index mismatch` on every AppendEntries.
- `GET /admin/cluster/status` shows nodes with different `last_log_term`
  values and no path to convergence.

Known causes:

1. **A node was started with an empty data directory under its old node
   ID.** The data directory holds `raft.db`, so the node has forgotten its
   Raft vote ([CONSISTENCY.md](https://github.com/hearth-auth/hearth/blob/main/docs/dev/CONSISTENCY.md) G9). A node of this
   release then ends with an error; a node of an earlier release goes on.
   This is the most likely cause, because older revisions of these guides told operators
   to replace a node this way.
2. **A node was restored from a backup on its own**, so its state comes
   from a different point than its peers.
3. **Clock skew** larger than the leader-timestamp tolerance — see the
   prerequisites in the [Clustering Guide](./clustering.md). Fix NTP first.

### Recovery steps

Membership lives in each node's `raft.db`. Editing `cluster.peers` in
`hearth.yaml` does not change it, and a node initialises Raft only when its
data directory is empty. A membership change needs a leader with a quorum
([Changing the membership](./clustering.md#changing-the-membership-hearth-cluster-members)),
and it does not repair logs that have diverged. So you cannot shrink the
cluster to the surviving side, and you cannot re-add a wiped node under its
old ID. The only recovery is to stop the cluster and start again from one
node's data.

1. **Stop every node.**

   ```bash
   for n in node-1 node-2 node-3; do
     ssh $n "systemctl stop hearth"
   done
   ```

2. **Take a signed backup of every node** before you change anything.
   These backups are your evidence and your source of data. Store them
   off the cluster:

   ```bash
   hearth backup create \
     --data-dir /var/lib/hearth/data \
     --include-audit \
     --sign-key /etc/hearth/backup-signing.pem \
     --output /backups/divergence-$(hostname)-$(date +%s).hearth-backup
   ```

   `hearth backup create` takes an exclusive lock on the data directory,
   so the node must be stopped (step 1). Restore refuses an unsigned
   archive outside dev mode. If the signing key lives only on a separate
   backup host, omit `--sign-key` and run `hearth backup sign` on each
   archive there ([Signed archives](./backup.md#signed-archives)).

3. **Pick the authoritative node.** This is a business decision: usually
   the node whose data has the most recent user-visible writes. Compare the
   archives:

   ```bash
   hearth backup inspect --input /backups/divergence-node-1-<ts>.hearth-backup
   # Prints per-realm record counts: users, credentials, clients, roles,
   # groups, orgs, audit.
   ```

   Sessions are **not** in the archive, so the counts show which node holds
   more durable records, not which node served more logins.

4. **Start again from the authoritative node's backup.** Choose one:

   - **One node (supported).** Restore the backup onto one node and run it
     without a `cluster:` section, as described in
     [Restoring to a new node](./backup.md#restoring-to-a-new-node).
   - **A new cluster (experimental).** Follow the upgrading guide's
     [rebuild procedure](./upgrading.md#cluster-purged-log-upgrade):
     every node starts with an empty data directory, you restore the
     backup once into one empty data directory, and you copy that directory
     to every node before the new cluster first starts. Never restore once
     per node, and never restore into a cluster that has already started.

5. **Reconcile lost writes.** Compare the restored state with the backups
   of the other nodes from step 2, to find writes that only the losing
   side had. Make them again through the normal API, as the relevant user
   or admin.

### Prevention

- Never start a member's node ID on an empty data directory
  ([CONSISTENCY.md](https://github.com/hearth-auth/hearth/blob/main/docs/dev/CONSISTENCY.md) G9). Replace a failed node by a
  new node ID ([Replace a dead voter](./clustering.md#replace-a-dead-voter)).
- Never restore a backup into one node of a cluster.
- Take backups from the leader, and keep a history of them. See
  [Cluster deployments](./backup.md#cluster-deployments).

---

## Post-incident signing-key rotation

Hearth's restore path preserves signing keys (HEA-745) so that JWTs
issued before backup remain valid after restore. This is the right
default for routine operations. After certain incidents the **opposite**
property is required: every pre-incident JWT must be invalidated. Examples:

- Suspected leak of a realm's PKCS#8 signing key (e.g. operator
  workstation compromise, accidental commit of `realm:key:*` storage
  bytes).
- Cryptographic-library CVE that retroactively weakens existing tokens.
- Compliance requirement to invalidate all tokens after a privileged
  user offboards.

### Rotation procedure

Rotation issues a new key and, by default, **revokes every retired key
for the realm**. A token signed with the old key stops validating at
once. That is what makes rotation a remedy for a leaked key: while the
old key stays valid, whoever holds it keeps minting new credentials.

A *planned* rotation — routine key hygiene, no incident — may keep
existing sessions alive by opting into a grace window, during which
JWKS serves both keys so relying parties can re-fetch before their
tokens fail. Never use a window after a compromise.

1. **Issue the rotation.** Call the admin API with the realm's UUID:

   ```bash
   curl -s -X POST \
     -H "Authorization: Bearer $ADMIN_TOKEN" \
     -H "X-Realm-ID: <realm-uuid>" \
     https://auth.example.com/admin/realms/<realm-uuid>/rotate-signing-key
   # Returns: {"message":"signing key rotated","grace_period_secs":<N>}
   ```

   `X-Realm-ID` is **mandatory** on every `/admin` route — without it the
   server answers `400 {"error":"missing X-Realm-ID header"}`, not `401`.
   `$ADMIN_TOKEN` must carry `hearth.admin`, because a rotation without a
   grace period signs out everyone in the realm, administrators included.
   It must belong to the realm named in the path or to the system realm. An
   operator uses a [system-realm token](./clustering.md#system-realm-tokens),
   with `X-Realm-ID: 00000000-0000-0000-0000-000000000000`. `X-Realm-ID`
   always names the realm that issued the token. Any other token gets `403`.

   The response reports `"grace_period_secs":0` — the retired key is
   revoked. This is the correct call for an incident.

   The rotation also records, in the same atomic write, every key it
   retires or revokes. A later backup restore — even of an archive made
   before the rotation, and even after the realm is deleted — refuses to
   reinstall any of them, so restoring an old backup cannot undo the
   revocation.

   For a **planned** rotation, ask for a window explicitly:

   ```bash
   curl -s -X POST \
     -H "Authorization: Bearer $ADMIN_TOKEN" \
     -H "X-Realm-ID: <realm-uuid>" \
     "https://auth.example.com/admin/realms/<realm-uuid>/rotate-signing-key?grace_period_secs=3600"
   ```

   Choose a window that matches your slowest RP's JWKS cache TTL plus a
   margin — 1 hour suits an internally-controlled fleet that polls JWKS
   every 5 minutes. A value that is not a non-negative integer is
   rejected with `400`.

   From the command line: `hearth realm rotate-signing-key <name>
   --grace-period 1h --url https://auth.example.com --token-env ADMIN_TOKEN`.

   A rotation writes a `realm_updated` audit event with
   `metadata.action = "rotate_signing_key"`.

   In a cluster, rotation is visible to every node: the rotation epoch is
   persisted alongside the key material and replicated, and each node drops
   its local signing-key and token-claims caches when it sees the epoch
   move. You do not need to restart the other nodes.

2. **Know when tokens signed by the old key stop working.** After a
   revoking rotation Hearth refuses them at once, access tokens and refresh
   tokens alike, so every app has to sign its users in again. A resource
   server that checks tokens by itself refuses them once it has fetched the
   new JWKS: restart it, or clear its JWKS cache, if you cannot wait for the
   cache to expire.

   A rotation does not end browser sign-ins. To end one, revoke the session
   with `DELETE /admin/sessions/{id}` (list a user's sessions with
   `GET /admin/users/{id}/sessions`).

3. **Verify rotation took effect.** After a revoking rotation the
   realm's JWKS carries only the new key. After a rotation with a
   window it carries two (active + retiring) until the deadline:

   ```bash
   curl https://auth.example.com/realms/production/.well-known/jwks.json
   ```

4. **For a true compromise**: in addition to rotation, audit-log every
   API call and admin action since the suspected leak window — the
   leaked key signed those tokens, so anything authenticated by them
   needs review.

### When to combine rotation with restore

If you restored from a backup *and* the backup itself was suspect (the
leak window predates the backup), perform restore first, then rotate
immediately. The restored realm comes up with the original
signing key (per HEA-745); rotation then invalidates that key and all
tokens issued before rotation.

---

## No administrator can sign in

Keep at least two operators, accounts in the system realm with `hearth.admin`: then the other one
can help in the console. When nobody is left, for example after a restore that brought an old
system realm, or when the realms come from `hearth.yaml` and the server never had an operator,
create a new one on the host. You need the host's shell, the same
`hearth.yaml` and the same `HEARTH_MASTER_KEY` and `HEARTH_KEK` as the server.

Run it as the user that runs the service: files that root creates in the data directory can stop the
service from starting. With the unit from `deploy/systemd`, `systemd-run` gives the command that user
and the environment of the service:

```bash
systemctl stop hearth
systemd-run --pipe --wait --uid=hearth --gid=hearth \
  --property=WorkingDirectory=/var/lib/hearth \
  --property=EnvironmentFile=/etc/hearth/hearth.env \
  /usr/local/bin/hearth admin create --config /etc/hearth/hearth.yaml --user ops@example.com
systemctl start hearth
```

The command prints one link to stdout. Open it after the server runs again and set the password.
The link works once and expires like every link for a first password. Treat it like a password:
whoever opens it first sets the password. The first sign-in then asks for a code sent to the address
of the account and for a second factor. When mail does not work, set `email.transport: log` with
`email.allow_log_transport_in_production: true` until you have signed in: Hearth then asks for no
code, so whoever opens the link first owns the account.

- It creates a new account and never changes an existing one. When the address is already taken in
  the system realm, use another address, then repair the old account in the console.
- It also works while other operators exist, and says how many there are.
- It closes the setup page of the first start, if that was never used.
- It also helps when the first administrator was set up with a wrong address, so that the mail to
  confirm it never arrived. A restart opens no new setup page. Open the link in the file
  `.verification_url` in the data directory, or create another account with this command.
- The audit trail of the system realm records the account and the role, with `issuer` set to
  `host CLI`.
- A cluster node's data directory is refused, because the account would exist on that node only.
  `--sole-cluster-node` accepts it for a node that is the cluster's only member, as for
  [`hearth admin token`](./clustering.md). On a cluster, two operators are the only simple way back.

---

## Full-restore procedure

This is the procedure for rebuilding a deployment from a backup archive
after total data loss (disk failure with no snapshot, accidental `rm
-rf`, ransomware). It is the same as the [routine restore in the Backup
guide](./backup.md#restoring-to-a-new-node) but with an explicit
post-restore validation checklist appropriate for an incident.

1. **Install Hearth** at the same major.minor version as the backup. The
   archive `manifest.json` records the source `hearth_version`; verify
   with `hearth backup inspect --input <archive>` before continuing.

2. **Prepare an empty data directory** and restore:

   ```bash
   mkdir -p /var/lib/hearth/data
   hearth backup restore \
     --input /backups/latest.hearth-backup \
     --config /etc/hearth/hearth.yaml \
     --data-dir /var/lib/hearth/data
   chown -R hearth:hearth /var/lib/hearth/data   # the user that runs the service
   ```

   Exit code `0` means every record imported cleanly. Exit `1` means
   partial success: the report names each record that was not restored, and
   the realm stays suspended until you restore the same archive again or
   unsuspend it. Exit `2` means the archive is unreadable or was refused; try the
   previous backup.

   Restore authenticates the archive first: its manifest signature must verify
   against `security.backup.verify_key` (read from `--config`, or pass
   `--verify-key`). An unsigned archive, a bad signature, or no configured key
   is refused before anything is written — see
   [Signed archives](./backup.md#signed-archives). In an incident, do **not**
   reach for `--allow-unsigned` to get past a refusal: an archive that fails
   authentication may be the attacker's. Use it only for an archive whose
   origin you have established out of band.

3. **Verify signing-key continuity.** Hearth's restore preserves the
   per-realm Ed25519 signing key (HEA-745). A token issued before backup
   should still validate. Use `curl` plus `jq` to compare a saved JWKS
   from before the incident against the post-restore JWKS:

   ```bash
   hearth serve -c /etc/hearth/hearth.yaml &
   sleep 5
   curl -s https://auth.example.com/realms/production/.well-known/jwks.json \
     | jq '.keys[0].kid'
   # Compare against the kid saved from the pre-incident JWKS snapshot.
   # They MUST match.
   ```

4. **Confirm operator-console access.** The restore's last lines say what it
   did with the **system realm** — the realm that holds every operator-console
   account — based on what was actually imported:

   - `System realm: N operator-console account(s) restored; …` — those
     operators sign in at `/ui/admin/login` with their original passwords and
     second factors (sessions are not restored, so everyone signs in again).
     The line also says what happened to the system signing key; into an empty
     data directory the archived key is installed, so system-realm tokens keep
     their `kid`. Any operator reported as refused did **not** come back. Sign
     in once now: the cluster endpoints (`/admin/cluster/*`) and every
     cross-realm operation need a system-realm token.
   - `System realm: this restore did NOT restore operator-console access — …`
     — the archive carried the system realm but no operator came back from it
     (each was already present and kept, or was refused). Existing operators
     keep their current credentials; check the counts it prints.
   - `This restore does not contain the system realm …` — the archive brought
     back no operator account, and a restored store holds realms, so the
     first-run setup URL is not issued. Restore the system realm from another
     archive **before** you start the server: an unfiltered
     `hearth backup create` (it includes the system realm), or a
     `POST /admin/backup` made by a system-realm caller on this release or
     later. HTTP exports from v1.6.11 and earlier never carried it. A second
     restore into the same data directory adds it:

     ```bash
     hearth backup restore \
       --input /backups/system-realm.hearth-backup \
       --config /etc/hearth/hearth.yaml \
       --data-dir /var/lib/hearth/data
     ```

   Tenant realms' own admins keep working against `/admin` with their realm's
   `X-Realm-ID` either way. See
   [Restoring the system realm](./backup.md#restoring-the-system-realm) for the
   skip / merge / overwrite rules and who may restore it.

5. **Run the test-restore drill checklist** (below) against the new
   deployment to confirm functional parity, then cut over traffic.

---

## RTO and RPO estimation

These are baseline planning numbers, not guarantees. Measure on your
actual hardware and storage during the [test-restore
drill](#test-restore-drill-checklist).

### Recovery Point Objective (RPO) — how much data you can lose

> **Hearth has no point-in-time recovery, no WAL archiving, and no
> incremental backup.** Your recovery point is the last successful full
> backup. See the [backup guide's RPO
> statement](./backup.md#recovery-point-objective-rpo).

Worst-case data loss is **the backup interval plus the duration of one
backup run** — the recovery point is the *start* of a run, not its end:

| Backup cadence | Worst-case data loss |
|---|---|
| Hourly | ~1 hour + one run |
| Every 6 hours | ~6 hours + one run |
| Daily (typical) | ~24 hours + one run |

Measure your own run duration. In the restore drill, `POST /admin/backup` of a
realm with 1,000,000 users took 9.7 s ([Measured times](#measured-times)), so the
backup interval is the dominant term. Do not use the restore time as an
estimate of the backup time: in the same drill, the restore took 65 times
longer than the backup.

RPO is dominated by your backup schedule, not by Hearth's recovery
mechanics. Hearth itself is durable to the last `fsync` — for any single-
node crash without disk loss, RPO is effectively zero because the WAL
replays on startup.

**Do not read that as disk-loss protection.** The WAL lives inside the data
directory, is truncated in place on rotation rather than retained as
history, and is never shipped off-host. It recovers a crashed process, not
a lost disk.

Cluster mode is experimental and is not a recovery plan: plan your RPO on
backups alone.

An archive reflects one point in time across all its realms: the exporter
reads one storage snapshot, taken when the backup starts — see [Referential
consistency](./backup.md#referential-consistency--one-snapshot-per-backup).

### Recovery Time Objective (RTO) — how long recovery takes

RTO is the sum of these times:

1. The time to get a host and to copy the archive to it. The restore drill
   does not measure this time.
2. The restore (`hearth backup restore`).
3. The start of the server until `/readyz` answers 200.

After a restore, every user must sign in again, because a backup does not
carry sessions ([What a backup does not
carry](./backup.md#what-a-backup-does-not-carry)).

#### Measured times

The [restore drill](./backup.md#restore-drill) measured these times on
2026-10-31, with the server code of `main` at `03f55580` (v4.7.0). Each
imported user has a password (#710). The runner is a GitHub-hosted runner
with 4 CPUs and 16 GB of memory. Each run passed all 15 checks of the drill.

| Users (one realm) | Archive | `POST /admin/backup` | Restore | Start until `/readyz` answers 200 | Recovery (restore and start) | Run |
|---:|---:|---:|---:|---:|---:|---|
| 250,000 | 113.6 MiB | 2.5 s | 2 min 46 s | 1.0 s | 2 min 47 s | [41180643000](https://github.com/hearth-auth/hearth/actions/runs/41180643000) |
| 500,000 | 227.6 MiB | 4.6 s | 4 min 19 s | 1.0 s | 4 min 20 s | [41184433213](https://github.com/hearth-auth/hearth/actions/runs/41184433213) |
| 1,000,000 | 455.4 MiB | 9.7 s | 10 min 27 s | 1.0 s | 10 min 28 s | [41180633499](https://github.com/hearth-auth/hearth/actions/runs/41180633499) |

The restore time changes from run to run. On 2026-10-30, when the imported
users had no password, the same drills gave archives of 67.4, 135.0 and
270.4 MiB, and restores of 2 min 41 s, 3 min 42 s and 9 min 10 s
([41100519533](https://github.com/hearth-auth/hearth/actions/runs/41100519533),
[41100522563](https://github.com/hearth-auth/hearth/actions/runs/41100522563),
[41097818397](https://github.com/hearth-auth/hearth/actions/runs/41097818397)).
On 2026-10-29, before #696, they restored in 1 min 28 s, 4 min 4 s and
7 min 38 s
([40941183987](https://github.com/hearth-auth/hearth/actions/runs/40941183987),
[40941187987](https://github.com/hearth-auth/hearth/actions/runs/40941187987),
[40932385441](https://github.com/hearth-auth/hearth/actions/runs/40932385441)).
#696 changed the backup only, not the restore.

**The drill data is smaller than most production data.** Each imported user
has one password (a PBKDF2-SHA256 hash) and one custom attribute, but no MFA
factor and no group or organization membership. A realm with MFA factors,
groups or organizations gives a larger archive and a longer restore. Use
these times for a first plan only, and measure on your own data and
hardware.

The restore CLI processes one realm after the other. To make the RTO
shorter for a large deployment:

- Put the archive on the same disk as the target `--data-dir` before you
  start, so that the restore does not read it over the network.
- Use NVMe storage rather than SATA SSD, because every restored write is
  synced to disk.

### Supported deployment shape

The supported deployment is **one node, with backups to off-host storage
and a restore you have tested** (see the drill below). Your RPO is your
backup interval plus one run. Your RTO is the time to restore the latest
backup onto a new node and start it.

For one realm with 1,000,000 users, each with a password, on the drill
runner, one backup run took 9.7 s, and the restore and start took 10 min 28 s
([Measured times](#measured-times)). With hourly backups, the RPO is about
one hour. The RTO is about 11 minutes, plus the time to get a host and to
copy the archive to it.

Cluster mode is experimental and gives you no shorter RTO today. Hearth has
no operation that promotes a follower, and per-node state does not survive
a node switch ([Clustering Guide](./clustering.md)). A failed node can be
replaced by a new node ID while the other nodes keep a quorum
([Replace a dead voter](./clustering.md#replace-a-dead-voter)). A cluster
that has lost its quorum is restored from backup, as for one node.

---

## Test-restore drill checklist

Run this drill quarterly. An untested backup is not a backup.

1. **Pick the most recent backup** of production. Do not synthesise a
   test fixture — the point is to exercise real archive bytes.

   ```bash
   ls -la /backups/ | tail -5
   ```

2. **Stand up an isolated drill environment.** A laptop, a `tmpdir`, or
   a throwaway VM — anywhere with no network path to a production data
   directory.

   ```bash
   DRILL_DIR=$(mktemp -d)
   ```

3. **Restore the archive** into the drill environment and capture the
   exit code:

   ```bash
   set -o pipefail   # else the exit code below is that of `tee`
   hearth backup restore \
     --input /backups/latest.hearth-backup \
     --config /etc/hearth/hearth.yaml \
     --data-dir "$DRILL_DIR" \
     | tee /tmp/restore-report.txt
   echo "exit: $?"
   ```

   Pass criteria: exit `0`, every realm reports `created` counts matching
   the manifest, zero `errored` rows.

4. **Start a drill server** against the restored data:

   `hearth serve` has no `--data-dir` flag — the data directory comes from
   the config file only. Copy the production `hearth.yaml` to
   `/tmp/drill.yaml` and change these keys. Keep the `realms:` section: a
   realm that the file does not declare is archived at the start.

   - `storage.data_dir`: the drill directory.
   - `server`: remove `tls_cert_path`, `tls_key_path` and every other key,
     and set the two below. The drill then runs over plain HTTP on this
     machine.
   - `oidc.issuer`: the address of the drill server, else its sign-in page
     refuses every sign-in.
   - `email`: only the two keys below, so that the drill sends no mail.

   ```yaml
   server:
     trust_forwarded_proto: true
     trusted_proxies: ["127.0.0.1"]
   oidc:
     issuer: "http://127.0.0.1:8080"
   email:
     transport: log
     allow_log_transport_in_production: true
   ```

   Set the same environment variables as in production, then start it:

   ```bash
   hearth serve --config /tmp/drill.yaml --bind 127.0.0.1 --port 8080 &
   DRILL_PID=$!
   sleep 5
   ```

5. **Verify functional invariants.** All of them MUST pass; any failure is
   a backup integrity bug — file an issue immediately. Also read the restore
   report: a client it lists as not restored was refused because its archived
   record could not be restored as strong as its source (see
   [Client credentials](backup.md#client-credentials)).

   - [ ] JWKS responds for every realm in the manifest:
     ```bash
     curl -fsS http://127.0.0.1:8080/realms/<realm>/.well-known/jwks.json
     ```
   - [ ] Signing-key continuity holds — `kid` matches the pre-restore
     production JWKS:
     ```bash
     diff \
       <(curl -fsS https://auth.example.com/realms/<realm>/.well-known/jwks.json | jq .keys[0].kid) \
       <(curl -fsS http://127.0.0.1:8080/realms/<realm>/.well-known/jwks.json | jq .keys[0].kid)
     ```
   - [ ] At least one known user can authenticate with their existing
     password (run against the drill server, not prod) — navigate to the
     browser login UI and sign in manually:
     ```
     http://127.0.0.1:8080/ui/realms/<realm>/login
     ```
     Hearth does not support `grant_type=password` (ROPC was removed in HEA-1862).
     Use the browser-based authorization code flow for user credential verification.
   - [ ] At least one OAuth client can complete `client_credentials` and
     the returned access token validates:
     ```bash
     TOKEN=$(curl -fsS -X POST http://127.0.0.1:8080/realms/<realm>/token \
       -d grant_type=client_credentials -d client_id=<id> -d client_secret=<secret> \
       -d scope=<scope> | jq -r .access_token)
     curl -fsS http://127.0.0.1:8080/realms/<realm>/introspect \
       -d token="$TOKEN" -d client_id=<id> -d client_secret=<secret>
     # expect "active":true
     ```
   - [ ] The same client is still **refused without its secret** — a restore
     that dropped the credential would turn it into a public client that
     anyone knowing its `client_id` can act as:
     ```bash
     curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8080/realms/<realm>/token \
       -d grant_type=client_credentials -d client_id=<id>
     # expect 401
     ```

6. **Tear down and document.**

   ```bash
   kill "$DRILL_PID"
   rm -rf "$DRILL_DIR"
   ```

   Record the drill outcome (date, archive name, exit code, time to
   restore, any failures) in your operational log. Track the trend over
   time — restore times that creep upward signal storage growth that may
   threaten your RTO target.

7. **Schedule the next drill.** Quarterly minimum, monthly for
   deployments with strict RTO commitments.

---

## Related material

- [Upgrading Guide](./upgrading.md) — pre-upgrade checklist, binary swap, rollback procedure.
- [Backup and Restore Guide](./backup.md) — archive format, CLI
  reference, scheduled-backup recipes.
- [Clustering Guide](./clustering.md) — multi-node operation,
  certificate management, peer configuration.
- [Storage Sizing Guide](./storage-sizing.md) — tier latencies and
  capacity planning baselines.
- [Security Hardening Guide](./security-hardening.md) — production
  configuration for the security-sensitive surfaces touched in this
  guide.
- HEA-745 — the signing-key persistence fix and regression test
  referenced throughout the post-incident sections.
