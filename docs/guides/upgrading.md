# Upgrading Hearth

**Audience:** operators running a Hearth deployment who need to upgrade to a newer release.
**Goal:** Replace the running binary (or container image) safely, verify the new version is healthy, and know exactly how to roll back if something goes wrong.
**Time to complete:** 5–10 minutes for a single-node deployment; 15–30 minutes for a cluster.

Hearth is a single-binary server with an embedded storage engine. Upgrading means swapping the binary (or container image) and restarting the process. There is no separate database migration tool or schema migration step — WAL format migrations run automatically on startup.

---

## Before you start

### Pre-upgrade checklist

Work through this list for every upgrade, including patch releases.

- [ ] **Read the CHANGELOG.** Check `CHANGELOG.md` for your target version. Look for `### Changed`, `### Removed`, and `### Security` entries that affect your configuration or integration. Breaking changes are prefixed `**Breaking:**`.
- [ ] **Check your file with the new version, before you stop the old server.** Put the new binary beside the old one and run it on your file, with the server's environment variables. It writes nothing. Fix what it names and run it again until it passes:

  ```bash
  ./hearth-linux-amd64 config validate /etc/hearth/hearth.yaml
  ```

  A file with your fixes may not load in the old version, so keep the old file until the new version runs.
- [ ] **Copy the data directory.** This copy is your way back ([rollback](#rollback-procedure)). Stop the
  server first (step 1 of the [upgrade procedure](#upgrade-procedure)), then copy the whole directory,
  with owners and permissions:

  ```bash
  cp -a /var/lib/hearth/data /var/lib/hearth/data.pre-upgrade
  sync
  ```

  Keep the copy as safe as the data directory itself, and delete it when you are sure of the upgrade.
  When a release changes the store format, its first start tries the upgrade on a copy beside the data.
  Keep free space of twice the size of `hearth.wal` on that volume. With too little, the start is refused
  (`The disk is full`), the data stays as it was, and the old version still starts on it.
- [ ] **Take a backup too.** Run this immediately before the upgrade — even if you took one last night.

  > **Stop the server first.** `hearth backup create` opens the store directly and
  > the data directory carries an exclusive `LOCK`. Against a running instance it
  > exits `2` with `data directory '…' is already locked by another process`. So the
  > real order is: stop the service (step 1 of the [upgrade procedure](#upgrade-procedure)),
  > take the backup, install the new binary, start. Budget the backup into your
  > downtime window rather than treating it as a pre-flight step.

  > **Give it the key-encryption key.** A production store's signing keys are
  > encrypted at rest, and the command cannot read them without the KEK. Export
  > `HEARTH_KEK`, or pass `--config` pointing at the `hearth.yaml` that carries
  > `security.key_encryption_key`. `HEARTH_MASTER_KEY` must be set as well, just
  > as it is for `serve`. `HEARTH_BACKUP_PASSPHRASE` protects the archive; without
  > it the command refuses to run. Keep the passphrase: a restore needs it.

  > **Sign it now, not during a recovery.** If you ever need
  > this archive, a restore refuses an unsigned archive outside dev mode
  > (exit `2`: `the archive is unsigned` with a verify key configured,
  > `no backup verify key is configured` without one). Pass
  > `--sign-key` so the archive is restorable the moment it is written. If the
  > signing key lives only on a separate backup host, copy the archive there and
  > run `hearth backup sign` on it before you start the upgrade — do not leave
  > that step for the middle of a recovery. Do not sign this archive again with
  > the new release: the old release refuses an archive that the new one signed,
  > and you need the archive for a rollback. See
  > [Signed archives](./backup.md#signed-archives).

  ```bash
  # HEARTH_MASTER_KEY, HEARTH_KEK and HEARTH_BACKUP_PASSPHRASE
  set -a; . /etc/hearth/hearth.env; set +a
  PRE_UPGRADE=/backups/pre-upgrade-$(date +%Y%m%d-%H%M%S).hearth-backup

  hearth backup create \
    --data-dir /var/lib/hearth/data \
    --include-audit \
    --sign-key /etc/hearth/backup-signing.pem \
    --output "$PRE_UPGRADE"
  ```

  > **A bad `--data-dir` now fails loudly.** `backup create` refuses a path that
  > does not exist and refuses a store with no realms in it, and `backup verify`
  > refuses an archive with zero files. Until task 26.26 all three exited `0`, so
  > a typo'd path produced an empty archive that verified clean. Still read the
  > realm list from `backup inspect` (below) before trusting an archive.
  Verify it was written cleanly:

  ```bash
  hearth backup verify --input "$PRE_UPGRADE"
  ```

- [ ] **Record the current version.** You will need this for rollback.

  ```bash
  hearth --version
  ```

- [ ] **Inspect the backup manifest.** Confirm the archive records the current binary version, which you will need if a rollback requires a specific restore path:

  ```bash
  hearth backup inspect \
    --input /backups/pre-upgrade-<timestamp>.hearth-backup
  # Archive:           /backups/pre-upgrade-<timestamp>.hearth-backup
  #   format version : 4
  #   hearth version : 1.6.11-143-gcfb6c4f5   ← the binary that wrote the archive
  #   created at     : 2026-09-21T16:57:00Z
  #   signing key DEK: present (passphrase-protected)
  #   checksummed files: 42
  #   realms (2): …
  ```

  `format version` is the **archive** format (currently `4`). It is unrelated to the store format
  and the WAL format versions checked below.

  The `signing key DEK` line reports `present (passphrase-protected)` on every archive this
  build writes, whether or not `--encrypt` was passed — it is not a reliable signal for "was
  this archive encrypted". Every archive is encrypted with the backup passphrase
  (`HEARTH_BACKUP_PASSPHRASE`, or the prompt of `--encrypt`). Make sure you still have the
  passphrase before relying on this archive.

  **`checksummed files: 0` or an empty `realms` list means the archive is empty** — re-check the
  `--data-dir` path and take it again.

- [ ] **Check the store format version.** The file `FORMAT` in the data directory holds the
  store format version of the whole data directory:

  ```bash
  cat /var/lib/hearth/data/FORMAT
  # → hearth-store-format 7
  ```

  This build writes store format 7. It also reads store format 6, which releases 4.12.0 to
  4.18 wrote: the first start brings the data directory to format 7 and changes no record. An
  older build refuses the directory after that. **Take the backup above first: the only way back
  is to restore it with the old build.** If the first start is interrupted, start again.

  From then on Hearth notices a store file that is missing or was replaced
  ([Missing or replaced store file](./disaster-recovery.md#missing-or-replaced-store-file)).
  The first start itself cannot: format 6 keeps no list of its files. It takes the `*.sst` files
  that are there as the complete store and logs their numbers. It stops at a file that it cannot
  read and warns when `hearth.wal` is missing, but it does not notice an SST that was lost before
  the upgrade, or an old one that was copied back. If the directory was ever copied or repaired
  by hand, check the users and roles after the upgrade. At startup
  Hearth compares `FORMAT` with the versions it reads and refuses a data directory with a
  different version, before it reads a record:

  ```
  the FORMAT file of data directory '/var/lib/hearth/data' says "hearth-store-format 1"; this
  build reads store format 7 and upgrades store format 6. Run the build that wrote it, or see
  docs/guides/upgrading.md
  ```

  An empty data directory gets the version of the build that opens it. A directory that holds
  store files (`hearth.wal`, `hearth.keys` or `*.sst`) but no `FORMAT` file is refused. A build
  older than 4.10.0 wrote it, or the file was lost in a copy. For an older store, use the backup
  steps below. For an incomplete copy, copy the directory again with `FORMAT`.

  A release that changes the store format says so in `CHANGELOG.md` with `**Breaking:**`. **A data
  directory of an older version than the ones above is not migrated.** To move it to this
  release, use the backup archive: it is a logical export of the records, not a copy of the
  store files, so it does not depend on the store format.

  1. Take a backup with the old build (the pre-upgrade backup above).
  2. Install the new build.
  3. Restore the backup into a new, empty data directory with `hearth backup restore`.
  4. Start the new build on that directory.

  The restore works only when the new build accepts the archive format version (see
  `hearth backup inspect` above). A release that changes the archive format also says so in
  `CHANGELOG.md`.

- [ ] **Check how old the data directory is.** A data directory that was first used with a release
  before 4.10.0 must go through a backup and a restore once, also when releases 4.12 to 4.18 already
  ran on it. Those releases start on it without an error, but they do not build the user lists
  that later releases read. The users themselves are complete and can sign in.

  When the server or an offline command upgrades the store format of a data directory, it first counts the users and their
  list entries on a copy. If entries are missing, it stops, names a realm, and changes
  nothing, so the release that ran until now still starts on the directory. The copy takes at most
  the size of `hearth.wal` on the same volume and is removed afterwards.

  To check by hand, open **Users** of a realm in the admin console. The first page
  looks right. Sort the list by name, or search for a part of a name: users are missing. New users
  and changed users do appear, so check with a user who has not changed since.

  To repair it:

  1. Stop the server and take a signed backup of all realms with the release that runs now, as
     described above. Do not use `--realm`.
  2. Install the new build.
  3. Restore the backup into a new, empty data directory with `hearth backup restore`, and set
     `storage.data_dir` to it.
  4. Start the new build and check the sorted list and the search again. Keep the old directory
     until you have done so.

  Everybody signs in again afterwards, because a backup carries no sessions
  ([What a backup does not carry](./backup.md#what-a-backup-does-not-carry)).

- [ ] **Check the WAL format version.** The WAL header layout is `[4B magic "HWAL"][2B version, little-endian]`. Read the current version directly:

  ```bash
  xxd -l 6 /var/lib/hearth/data/hearth.wal
  # → 00000000: 4857 414c 0100    HWAL..
  #                       ^^^^ version 1 (little-endian u16)
  ```

  **As of the current release the WAL format version is `1`, and it has not changed across any shipped
  v1.x release.** The only migration in the table is `v0 → v1`, which upgrades the legacy pre-header
  format. **An unchanged WAL version does NOT make in-place rollback safe.** The WAL and SST
  *headers* are versioned; the records inside them are not. Users, sessions, credentials and audit
  events are encoded with `postcard` (`src/codec.rs`), which is not self-describing and carries no
  per-record version, and those types change between releases — for example `AuditAction` gained
  `InvitationCreated`, `InvitationAccepted` and `InvitationRevoked` after v1.6.11. An older binary
  cannot decode a record that uses a variant or field it does not know. The store format version
  does not change for such an addition, because the newer build still reads the older records.
  See [Rollback](#rollback-procedure).

  When a bump *does* occur it is one-way: upgrading rewrites the file to the new version on startup,
  and the older binary will then refuse to start with `WAL format version N is not supported by this
  binary; upgrade Hearth or restore from backup`. See [Rollback](#rollback-procedure) for that path.

  The SST format moved from v3 to v4 in #445. A newer Hearth reads v3 files and writes v4; each
  compaction rewrites its v3 inputs as v4. A Hearth from before #445 refuses a v4 file at startup
  with `invalid magic bytes`, so a rollback past #445 also needs the copy of the data directory.

- [ ] **Confirm single-writer invariant.** Ensure no other process is pointing at the same `storage.data_dir`:

  ```bash
  flock --nonblock /var/lib/hearth/data/LOCK echo "lock is free" \
    || echo "LOCK is held — confirm which process owns it before proceeding"
  ```

---

## Upgrade procedure

### systemd (bare-metal / VM)

This procedure replaces the binary while the service is managed by systemd. Total downtime: the time for Hearth to stop cleanly plus startup time (typically 5–15 seconds).

1. **Stop the service.**

   ```bash
   sudo systemctl stop hearth
   ```

   `systemctl stop` sends SIGTERM. Hearth catches SIGTERM and drains in-flight HTTP requests before exiting cleanly (controlled by `operational.shutdown_timeout_secs`, default 10 s). Wait for the service to reach the `inactive` state before continuing:

   ```bash
   sudo systemctl is-active hearth
   # → inactive
   ```

2. **Install the new binary.**

   Download the release binary for your platform from [GitHub Releases](https://github.com/hearth-auth/hearth/releases) or build from source:

   ```bash
   # From GitHub Releases:
   sudo install -m 755 hearth-linux-amd64 /usr/local/bin/hearth

   # Verify the binary is in place:
   hearth --version
   ```

3. **Start the service.**

   ```bash
   sudo systemctl start hearth
   ```

4. **Confirm it is ready.**

   ```bash
   sudo systemctl is-active hearth
   # → active
   curl -fsS http://localhost:8420/readyz
   # → {"status":"ready","storage":"ok"}
   ```

   Check the journal for startup errors or warnings:

   ```bash
   sudo journalctl -u hearth -n 50
   ```

5. **Run post-upgrade verification** (see [Post-upgrade verification](#post-upgrade-verification)).

---

### Docker Compose

1. **Pull the new image.**

   ```bash
   docker pull ghcr.io/hearth-auth/hearth:<new-version>
   ```

2. **Update the image tag** in your `docker-compose.yml` (or `.env` file, if you parameterise the tag):

   ```yaml
   services:
     hearth:
       image: ghcr.io/hearth-auth/hearth:<new-version>
   ```

3. **Stop, remove the container, and start with the new image.** Do not use `restart` — it reuses the old container layer.

   ```bash
   docker compose -f deploy/docker-compose.yml stop hearth
   docker compose -f deploy/docker-compose.yml rm -f hearth
   docker compose -f deploy/docker-compose.yml up -d hearth
   ```

4. **Verify.**

   ```bash
   docker compose -f deploy/docker-compose.yml ps
   curl -fsS http://localhost:8420/readyz
   # → {"status":"ready","storage":"ok"}
   ```

---

### Helm (Kubernetes)

The Hearth Helm chart uses `strategy.type: Recreate` in its Deployment. This means the old pod is **stopped before the new pod starts**, ensuring only one process ever holds the WAL lock. **Expect a brief outage** (typically 5–30 seconds depending on image pull time) during every Helm upgrade.

1. **Update the chart** by editing your values file to reference the new image tag, or pass it directly:

   ```bash
   # Option A: set the tag inline
   helm upgrade hearth deploy/helm/hearth \
     -f my-values.yaml \
     --namespace hearth \
     --set image.tag=<new-version>

   # Option B: edit my-values.yaml first
   # image:
   #   tag: "<new-version>"
   helm upgrade hearth deploy/helm/hearth \
     -f my-values.yaml \
     --namespace hearth
   ```

2. **Watch the rollout.**

   ```bash
   kubectl rollout status deployment/hearth -n hearth
   # → Waiting for deployment "hearth" rollout to finish: 0 of 1 updated replicas are available...
   # → deployment "hearth" successfully rolled out
   ```

3. **Verify.**

   ```bash
   kubectl get pods -n hearth
   kubectl port-forward -n hearth svc/hearth 8420:8420 &
   curl -fsS http://127.0.0.1:8420/readyz
   # → {"status":"ready","storage":"ok"}
   kill %1
   ```

> **Why `Recreate` instead of `RollingUpdate`?** Hearth holds an exclusive advisory lock on `storage.data_dir` via `{data_dir}/LOCK`. A rolling strategy would start the new pod while the old one is still running and holding the lock — the new pod would crash-loop with:
>
> ```
> data directory '/var/lib/hearth/data' is already locked by another process;
> stop the running Hearth instance before starting a new one
> ```
>
> `Recreate` prevents this by ensuring only one pod is ever scheduled against the PVC at a time. An upgrade therefore has a short outage while the old pod stops and the new one starts. This chart runs one node; a [cluster](./clustering.md) is not deployed by it.

---

## Post-upgrade verification

Run these checks immediately after bringing the new binary up, regardless of deployment method.

- [ ] **Readiness endpoint responds.**

  ```bash
  curl -fsS http://localhost:8420/readyz
  # → {"status":"ready","storage":"ok"}
  ```

  `/readyz` confirms both that the process is alive and that the storage engine completed
  WAL replay and is accepting requests. A `503` here means storage is still recovering —
  wait and retry before directing traffic to this instance.

  For Kubernetes probes use the purpose-specific endpoints:

  | Endpoint | Purpose | Kubernetes probe type |
  |----------|----------|-----------------------|
  | `/health` | Process liveness — always 200 if the binary is running. Subject to the `security.allowed_hosts` check, so a probe addressed to a pod IP gets `400` | — |
  | `/healthz` | Same as `/health`, but answers whatever the `Host` header | `livenessProbe` |
  | `/readyz` | Readiness — verifies storage is responsive; fails until WAL replay completes. In cluster mode it also fails while the node knows no leader, or leads without a quorum (see the clustering guide) | `readinessProbe` |

  The Helm chart already routes these correctly. If you are writing your own Kubernetes manifests, configure `/healthz` as the liveness probe and `/readyz` as the readiness probe.

- [ ] **OIDC discovery documents are served for all realms.** Replace `<realm>` with each realm name in your deployment:

  ```bash
  curl -fsS https://auth.example.com/realms/<realm>/.well-known/openid-configuration \
    | jq .issuer
  # → "https://auth.example.com/realms/<realm>"
  ```

- [ ] **JWKS responds and signing key IDs are unchanged.** Compare the `kid` values against a snapshot taken before the upgrade. They must match unless you intentionally rotated signing keys.

  ```bash
  curl -fsS https://auth.example.com/realms/<realm>/.well-known/jwks.json | jq .
  ```

- [ ] **Admin API is reachable.**

  ```bash
  curl -fsS -H "Authorization: Bearer <system-token>" \
    -H "X-Realm-ID: 00000000-0000-0000-0000-000000000000" \
    http://localhost:8420/admin/realms | jq .
  ```

  Create the token in the console under **API Tokens**; see
  [System-realm tokens](./clustering.md#system-realm-tokens).

  `X-Realm-ID` is mandatory on every `/admin/*` route. Omit it and the call answers
  `400 {"error":"missing X-Realm-ID header"}` — which is easy to misread as an upgrade
  regression when it is a missing header.

- [ ] **No unexpected WARN or ERROR lines in the log** since startup. On systemd:

  ```bash
  sudo journalctl -u hearth --since "5 minutes ago" | grep -E 'ERROR|WARN'
  ```

  Expected warnings (harmless): none. Any `ERROR` line after successful startup is a regression — stop the server, roll back (see below), and file an issue.

---

## Rollback procedure

### Rollback means going back to the copy of the data directory

**Do not start an older binary on a data directory that a newer one has used. Put back the copy of the
data directory that you made before the upgrade.** An unchanged
WAL format version (the `xxd` check in the [pre-upgrade checklist](#pre-upgrade-checklist)) proves
only that the older binary can open the files; it does not prove it can decode the records in them:

- Records (users, sessions, credentials, audit events) are encoded with `postcard`
  (`src/codec.rs`). The encoding is not self-describing and carries no per-record version.
- Those types change between releases. An enum that gains a variant is the common case —
  `AuditAction` gained `InvitationCreated`, `InvitationAccepted` and `InvitationRevoked` after
  v1.6.11 — and postcard stores the variant *index*, so an older binary cannot decode a record the
  newer one wrote with a new variant. Such a change keeps the store format version, so the
  store format check does not stop the older binary; the failure surfaces when the unreadable
  record is read. The store format check refuses only a data directory with a different store
  format version.
- In **cluster mode**, a release can also change the Raft log format, so a cluster
  node cannot roll back in place either ([Cluster upgrades](#cluster-upgrades)).

The steps are the same whether or not the WAL version moved. Writes made after the upgrade are lost
unless you make them again. The archive of `hearth backup create` is an extra: use it when the copy is
gone, or to move to another machine ([backup.md](./backup.md#hearth-backup-restore)).

An older binary that finds a newer WAL refuses to start:

```
WAL format version N is not supported by this binary;
upgrade Hearth or restore from backup
```

### Steps

1. **Stop the new binary.**

   ```bash
   sudo systemctl stop hearth
   ```

2. **Keep the current data directory.** It holds the writes made since the upgrade.

   ```bash
   mv /var/lib/hearth/data /var/lib/hearth/data.post-upgrade-$(date +%s)
   ```

3. **Put the copy back.**

   ```bash
   cp -a /var/lib/hearth/data.pre-upgrade /var/lib/hearth/data
   ```

4. **Reinstall the previous binary.**

   ```bash
   sudo install -m 755 hearth-linux-amd64 /usr/local/bin/hearth   # the file of the old release
   hearth --version  # confirm
   ```

5. **Start the service.** It needs the same `hearth.yaml`, `HEARTH_MASTER_KEY` and `HEARTH_KEK` as before
   the upgrade.

   ```bash
   sudo systemctl start hearth
   curl -fsS http://localhost:8420/readyz
   # → {"status":"ready","storage":"ok"}
   ```

6. **Reconcile writes made since the upgrade.** Any writes that occurred between the upgrade and the rollback will be missing from the data directory. Cross-reference your application's own request logs for the window between upgrade time and rollback time and replay them via the admin API if needed.

### Rollback on Kubernetes (Helm)

```bash
# View revision history
helm history hearth -n hearth

# Roll back to the previous revision
helm rollback hearth -n hearth
```

`helm rollback` re-applies the previous Helm release values (including the old image tag). The Recreate strategy ensures the old pod is fully terminated before the rollback pod starts.

> `helm rollback` alone is not enough — you must also put back the copy of the data directory before the old pod starts (steps 2 and 3 above). On Kubernetes, make that copy as a snapshot of the volume before the upgrade.

---

## Known upgrade notes

Read the `CHANGELOG.md` entries between your version and the target version before you upgrade.
A change that needs operator action is marked **Breaking**, under `### Changed`, `### Removed` or
`### Security`.

Every config struct uses `deny_unknown_fields`, so an unknown or misspelled key stops startup.
A key of a feature that Hearth removed stops startup with an error that names the feature
(`src/config/removed.rs`).

An application that you switched off in the last hour before the upgrade: switch it on and off
again after the upgrade. Tokens that it got before the upgrade can otherwise work until they
expire.

### From v6 to v7

v7.0.0 reads the data directory of v6 and changes nothing in its format. Users, sessions, tokens and
signing keys are kept. An app can still have to send a user to the sign-in again, when a stricter rule
of v7.0.0 refuses its refresh: after step 3 and step 9, and for a user who signed in without a second
factor that is required now. To go back, you need the [copy of the data directory](#rollback-procedure).

Before the upgrade:

1. Run `hearth config validate` with the new version. It names what the start now refuses, among others
   a mail template with a mistake, `security.captcha` without its keys, a required second factor that no
   allowed method offers, an attribute of `type: enum` without `enum_values`, and a realm named `agents`.
2. If a provider maps `sub`, `email` or `external_sub`, read
   [Providers that match people by another user ID](#providers-that-match-people-by-another-user-id).
   With a wrong mapping nobody can sign in through that provider. If a provider has a
   `userinfo_endpoint`, read [Providers with a userinfo endpoint](#providers-with-a-userinfo-endpoint).
3. Set `trust_level: first_party` on your own applications that show no consent page now. Every
   third-party application [asks for consent](#applications-that-asked-for-no-consent) from now on, also
   one that was imported from Keycloak or got `require_consent: false` over the admin API.
4. Check that your mail transport delivers. A person who signed in with only a password now needs a
   mailed code to set up the first second factor. With `email.transport: log` Hearth does not ask for it.
5. Look at [the scopes and parameters that your apps send](#sign-in-requests-of-apps). An app of your own
   can lose the `permissions` in its tokens without an error, and a sign-in with `prompt=login` or
   `max_age` can be refused. An app that redeems magic links at `/token` must now send its `client_id`,
   and its secret if it has one.
6. Look for scripts that read a [webhook secret](#webhook-secrets),
   [assign roles or read the audit log](#where-a-role-may-be-assigned), or rotate a realm's signing key,
   which now needs `hearth.admin`.
7. The hosted pages now offer a passkey after each sign-in without one. Set
   `auth.passkey_prompt: "off"` in the new file if you do not want that.
8. If you run a cluster, follow [the steps for a cluster](#upgrading-a-cluster-from-v6-to-v7).
9. If `oidc.issuer` or `token.issuer` ends with a slash, tell your users that they sign in again.

Then upgrade the server, and after it the SDKs. The module path of the Go SDK ends in `/v7`. The
middleware of the Python and Go SDKs does not start in introspection mode without a client ID and a
client secret.

These are the points that concern most installations. The `CHANGELOG.md` section of 7.0.0 has them all.

### Audit chain check after the move to one audit engine

Older versions wrote the audit log of a realm through two engines at once. If both wrote in the
same realm, the hash chain split, and `POST /admin/audit/verify` answers `"ok": false`. No event is
lost or changed by such a split, and new versions do not cause it. Hearth does not rewrite old
events, so a realm whose chain split before the upgrade keeps answering `"ok": false`.

The check alone cannot tell a split from tampering. So for each realm:

1. Run the check **before** the upgrade and write down the answer. Export the audit log and keep the
   file outside the server ([Exporting events](./auditing.md#exporting-events)).
2. Run the check again after the upgrade.
   - It was `true` and is now `false`: this upgrade did not cause it. Treat it as possible tampering.
   - It was `false` and is now `true`: the server's clock may have been changed, which older versions
     reported as a broken chain. The answer does not prove that this was the only reason, so compare
     the events with an earlier export once.
   - It was `false` before and still is: compare the events with an earlier export, or with what your log system
     received. A split leaves every event as it was. A missing or changed event that your retention
     settings do not explain is a sign of tampering.
3. For a realm that stays `false`, keep regular exports outside the server and compare them, because
   the check can no longer find a later change there. Realms created after the upgrade are not
   affected.

---

### Callback addresses of sign-in providers

The callback address of each OIDC, Google, GitHub or Apple provider now ends in its key:
`/ui/realms/{realm}/federation/callback/{provider key}`. The older addresses answer `404`. SAML
providers are not affected.

1. Before the upgrade, add the new address at each provider and leave the old one in place.
2. Upgrade, and sign in once with each provider.
3. Remove the old address at each provider.

If a provider takes only one address, change it right after the upgrade. Sign-in through that
provider may not work between the two steps.

### Tokens from before v5.0.0

v5.0.0 names the kind of each token in its header and refuses tokens without it. So every token from
an earlier version stops working with the upgrade, even if it has not expired:

- **Access tokens**, also of service clients, and operator tokens from the admin console or
  `hearth admin token` answer `401`. Introspection says `"active": false`.
- **Refresh tokens** answer `400` with `invalid_grant`.

What to do:

1. Tell your users that they sign in once more in every application. An application that follows the
   OAuth standard starts that sign-in by itself after `invalid_grant`.
2. After the upgrade, create new operator tokens, and give them to every script and metrics scraper
   that holds one.

The signing keys stay, so applications and APIs need no new key set. Client secrets and the SCIM
token of `hearth.yaml` also keep working. An ID token from before the upgrade still works as
`id_token_hint` at sign-out. Links in password reset and email verification mails keep working until
they expire.

### Realms that list their sign-in methods

`allowed_auth_methods` now covers sign-in through a provider (`federation:`) too. If a realm sets the
list and has providers, add `federation` to the list before the upgrade. Otherwise Hearth does not
start, and names the realm and the setting; `hearth config validate` shows the same message. A realm
without the list needs no change.

### Objects stored twice under one name

Up to v4.18.7, nodes that started at the same moment could store a protected resource, a role or
a group of `hearth.yaml` twice. The newer release prevents this but does not remove existing
copies: delete the extra one, then restart a node to apply the file again.

### Applications in `hearth.yaml`

Every key of an application in `hearth.yaml` is now applied on each start and reload, and the
application changes nowhere else. Before the upgrade:

1. An application without `trust_level` becomes third party: its users see a consent page, its
   tokens carry the granted scopes but no roles or permissions, and each token request must name a scope. For
   your own applications, add `trust_level: first_party`. This includes an application whose token a
   script or tool uses for the admin API: as a third party it gets `403`, because its token no longer
   carries the user's permissions.
2. If you generated a new secret for an application of the file, write that secret into
   `client_secret`. The file's value replaces the stored one.
3. Write into the file what you set for such an application over the admin API or in the console,
   for example `redirect_uris`, `cors_origins`, `mfa_required` or the logout addresses. A key that is
   not in the file goes back to its default.
4. If an application has a `grant_types` list without `refresh_token`, add it when the application
   needs refresh tokens. Hearth now enforces the list.

### Providers that match people by another user ID

This concerns you only if a provider in `hearth.yaml` maps `sub` (`claim_mappings`) or `external_sub`
(`attribute_map`), for example to an employee number. A sign-in that arrives without that claim or
attribute is now refused. Before, Hearth used the provider's own user ID, which could be the number
of another person. If the mapping never worked, for example because of a typing error in the claim's
name, **nobody can sign in through that provider after the upgrade** until you correct it.

1. Before the upgrade, look at the ID token or the assertion of a few users, for example with the
   provider's own test tool. Compare the names in it with the ones in `hearth.yaml`.
2. If the claim or attribute is missing, let the provider send it for every user, or correct its name.
3. If you do not need the mapping, remove it. Then everybody keeps the present link.
4. People who signed in without the claim are linked under the provider's own user ID. Once the claim
   arrives, Hearth knows them by the mapped ID, and an account holds only one identity of each
   provider. So the old link has to go first: the user signs in another way and unlinks the provider
   on the account page, or an administrator unlinks it. Then the next sign-in makes the new link.

**If `claim_mappings` maps `email` and also maps `sub` to `email`**, the ID by which Hearth knows
people changes. Before, `sub` got the value that the `email` mapping had just written (with
`email: upn`, the `upn`). Now every mapping reads the claims as the provider sent them, so `sub` gets
the provider's own `email`. To keep the present links, map `sub` to the claim that `email` names, in
this example `sub: upn`.

Keep one administrator who can sign in without the provider. A refused sign-in has the reason
`user_id` in the audit log, and the server log names the missing claim.

### Providers with a userinfo endpoint

Hearth now asks the `userinfo_endpoint` of an OIDC provider for the details that the ID token leaves out.

- If the endpoint has a private address, name its network in `security.login_providers.allowed_networks`.
  Otherwise the call fails, and a sign-in that still lacks the address, or the claim mapped to `email` or
  `sub`, is refused.
- If `sub` is mapped to a claim that only this endpoint sends, that claim is now the user ID. Before, it
  was the provider's own `sub`. An account holds only one identity of each provider, so a user who
  already has a link is refused ("already linked") until the old link is removed, as in step 4 of the
  section above. Or remove the `sub` mapping: then the present links stay.

### Applications that asked for no consent

An application that was imported from Keycloak with `"consentRequired": false`, or that got
`require_consent: false` over the admin API, showed no consent page. Now every third-party application
asks. At the next sign-in its users see the page once. Until then a refresh is refused
with `invalid_grant` (`consent_required`), so the application has to send them to the sign-in again, and
it can use no tool in their name. Before the upgrade, set `trust_level` to `first_party` for your own
applications: they show no consent page, and their tokens carry the user's roles and permissions.

### Sign-in requests of apps

These standard parameters now do what OpenID Connect says. Check an app that depends on the old answer:

- Hearth no longer refuses a `nonce` that it saw before. The app has to compare the `nonce` in the ID
  token with the one it sent.
- `prompt=consent` shows the consent page for a first-party app too. Remove it from the request if the
  users of that app should not see the page.

Look also at the `scope` that your apps send. A permission in it that the realm does not know now gets
`invalid_scope`. Before, Hearth left it out of the token without a word. The realm knows a permission
when it is registered, when a role grants it, or when a user holds it directly.

**A first-party app that names a permission or a bundle gets only what it names.** If it asks for
`openid` and a permission that its user does not hold, the browser sign-in now issues a token without
`permissions`. Before, the token held all permissions of the user. No error tells the app. If an app
needs all permissions of its user, let it ask only for standard scopes such as `openid profile email`.

An app that sends `prompt=login` or `max_age` asks for a new sign-in. Hearth now passes this on to an
outside provider and checks when the person signed in there. GitHub, and an OIDC provider that sends no
`auth_time`, cannot say it, so a sign-in through them is refused for such a request. Remove the parameter
from the app, or let its users sign in another way.

### MFA that no allowed method can meet

`hearth config validate` and the start now refuse `webauthn_required` where `mfa_methods` has no
`webauthn`, and `mfa_required_roles` or an application with `mfa_required: true` where it has
neither `totp` nor `webauthn`. Add the method to the list, or remove the requirement. Look also for
the startup warning that names organizations and applications whose stored requirement nobody can
meet.

### Denied tools

A tool deny (`tool.<name>.deny`, `toolgroup.<name>.deny`) now removes the tools that it covers from new
tokens. Tokens issued before the upgrade can still list them until they expire.

An API that reads the `permissions` claim itself sees a new deny only in the next token, so after at
most one access token lifetime (`token.access_token_ttl`, 15 minutes by default, or the value of the
realm). The answers of Hearth count it at once: `POST /v1/tools/invoke`, the decision endpoint and
introspection.

### Agents

An agent from before this version has no login. Create one with `POST /v1/agents/{id}/login/secret`,
then list its scopes with `PATCH /v1/agents/{id}/login`. The agent API keys are gone; stored keys are
not used.

The generated Go and TypeScript types of `CreateAgentApiKey`, `ListAgentCredentials` and
`RevokeAgentCredential` are gone too. Use `POST /v1/agents/{id}/login/secret`.

### Token exchange

- A client can exchange only its own tokens and the tokens of an application that lists it. The list
  is empty after the upgrade, so an exchange across applications answers `unauthorized_client` until
  you add each client to `token_exchange_clients` of the application that the token was issued to: in
  `hearth.yaml`, with `PATCH /admin/applications/{id}`, or in the console. For the delegated tokens of
  an agent, use `PATCH /v1/agents/{id}/login`.
- A token that names no client cannot be exchanged. A token from a magic link names the app that
  redeemed the link.
- An exchange for another resource keeps only the scopes that this resource defines. For a third-party
  application, the user must have agreed to these scopes for that resource.
- An `actor_token` without a `scope` allows nothing. Ask for the scope when you get that token.

### Approvals of tool calls

These changes concern you if you use `agent_auth.capabilities.approval`.

- The agent asks. `POST /v1/approval-requests` needs the token that the agent got for the user in a
  token exchange, and takes the user and the delegation chain from it. The body has `tool`,
  `parameters`, and optionally `action`, `context` and `expires_in_secs`; another field answers `422`.
  An administrator can no longer create a request.
- An approval covers one call with exactly the parameters of the request. Send the same `parameters`
  to `POST /v1/tools/invoke`.
- The answer to an approval no longer holds the capability token. The agent reads its request with its
  own token (`GET /v1/approval-requests/{id}`) and finds the token there.
- The user that the agent acts for can decide, on `/ui/account/approvals` or through the API. Agent
  administrators still can.
- Requests that are pending during the upgrade have no user and no parameters. They show as expired;
  the agent asks again.
- The internal approval webhook is gone. No setting could switch it on. To be told about a new
  request, subscribe a webhook to the event `approval_requested`.
- With a mail server configured, the user gets a mail when a request waits, at most one in five minutes.

### Webhook secrets

The answers of `/admin/webhooks` no longer hold `secret`. A script that reads the secret from there
has to get it from the place where you keep it, or set a new one with `PUT /admin/webhooks/{id}`. The
generated Python client of an earlier SDK expects the field and fails on these answers: update the SDK
together with the server.

### Trust policies

This concerns you if a realm has a policy at `/v1/cross-realm-policies`.

- The console now obeys the policy as the admin API does. An operator that the policy does not permit
  gets `403` on the pages of the realm.
- An operator can no longer add or delete a policy of a realm that has one. The administrators of the
  realm can, or a token made on the server with `hearth admin token`.
- To add or delete a policy, an administrator of the realm needs `hearth.realm.admin`.
  `hearth.agents.admin` alone is no longer enough.
- An operator can restore an archive into a realm that has a policy only with a token made on the
  server, or with `hearth backup restore` while the server is stopped. Otherwise the answer is
  `403 realm_limits_operators`.
- Backups now contain the policies. An archive from an earlier version has none: after you restore one,
  add the policies again.

### Realm names

`hearth config validate` and the start now refuse a realm with a reserved name: a word of the admin
URLs, such as `users` or `webhooks`, or an entry of `security.reserved_slugs`, such as `login`. If
you already have such a realm and the name is in `security.reserved_slugs`, set that list without the
name.

`agents` is such a word since v7.0.0, because the console has pages for agents.

For a word of the admin URLs, move the users to a realm with another name. Try the steps on a copy
of the data directory first. Nobody can sign in to the old realm from step 2 until their account has
moved.

1. Make a backup with the version that you have. A move deletes each moved user from the old realm.
2. Declare the new realm. Write its applications, roles, groups, permissions and sign-in providers
   into `hearth.yaml`, also those that were made in the console or over the API. Take the old realm
   out of the file and run `hearth config validate`.
3. Start the new version of Hearth and run
   `hearth realm move-users <old-name> --to <new-name> --url https://auth.example.com --token-env SYSTEM_TOKEN`.
   The variable holds a [system-realm token](./clustering.md#system-realm-tokens).
4. The command names each user who could not move, with the reason, and everything of a user that
   stays behind. Add what is missing and run it again: the other users have moved already.

| Comes along | Does not come along |
|-------------|---------------------|
| The account, the password, the authenticator app, recovery codes and passkeys | Applications that were made in the console or over the API: they get a new client ID in the new realm |
| Membership of an organization with the same slug | Organizations themselves, webhooks and the settings of the old realm |
| Roles, groups and permissions, when the new realm has the same ones | Roles, groups and permissions that give administrator rights |
| | Agents and links to outside sign-in providers |
| | SCIM external IDs: the directory has to link the users again |
| | Sessions and consents: everyone signs in again, at the new realm's addresses |

[Moving users between realms](config-migration.md#cross-realm-user-migration) has the details. A
cluster refuses the command: follow [A move in a cluster](config-migration.md#a-move-in-a-cluster).

### Roles, permissions and connectors in `hearth.yaml`

What the file no longer names is now switched off on each start and reload, also when a whole
`roles`, `permissions` or `federation` block is gone. Before the upgrade:

1. If a role, permission or connector came from the file and still counts for your users, put it back
   into the file. Compare the console's roles, permissions and identity providers pages with it.
2. Run `hearth config validate`. It now refuses a role with an unknown parent, a role that is
   declared twice, a role with a `hearth.*` permission and an unknown `scope_kind`. Such a role was
   left out before, with a line in the log. It also refuses a role with the name of a built-in role,
   such as `realm.admin`: such an entry replaced the permissions of that role, so administrators
   could lose their access. Declare a role of your own, with the built-in one as its parent. A
   built-in role that an earlier file changed gets its permissions back at the first start.

### Where a role may be assigned

A role is now assigned only where its `scope_kind` allows it. Assignments that exist keep working.
Before the upgrade:

1. Run `hearth config validate`. It refuses a seed user with an `organization` role, such as
   `org.owner`, and a seed user without an attribute that the realm requires.
2. Look for scripts that assign an `org.*` role without `org_id`, or a `realm` role with one. They
   get `400`. Name the organization, or give a role of your own `scope_kind: any`.
3. Look for scripts that rename, empty or delete a built-in role. They get `409` with
   `built_in_role`. Make a role of your own instead.
4. Look for scripts that read `/admin/audit`. An unknown parameter, an unknown action and a date that
   cannot be read get `400`. Before, the answer held every event.

### `hearth.yaml` in a cluster

Only the leader now applies the file, and a node whose file differs from the applied one is not
ready. Before the upgrade, make `realms`, `auth` and `email.branding` the same in the file of every
node. See [Changing `hearth.yaml` in a cluster](./clustering.md#changing-hearthyaml-in-a-cluster).

### The audit log of the operators

The daily prune now also covers the audit log of the system realm, which holds what operators do in
the admin console. **Events older than 90 days are deleted one minute after the first start.** To
keep them longer, put `security.system_realm_audit_retention_days` into the file with which the new
version starts for the first time; `0` keeps them for ever. An older version does not start with this
key, so add it to the new file only, not to the old one. In a cluster, put the same value into the
file of every node: the leader prunes, and any node can become the leader. If you are not sure,
[export the log](./auditing.md#exporting-events) before the upgrade.

The first cleanup also deletes everything else that expired and was kept until now: approval requests
and invitations that ended more than 90 days ago, webhook deliveries older than 30 days, and used or
expired links and codes. See [Data retention](./data-retention.md).

### The issuer and the pepper in a cluster

A cluster node whose issuer or password pepper does not fit the other nodes is not ready. Make them
the same on every node before the upgrade. While you change the issuer later, a rollout that waits for
each node to be ready (a Kubernetes StatefulSet does) stops at the first node: restart the others by
hand. A pepper can change with every node ready. See
[Settings that every node must share](./clustering.md#settings-that-every-node-must-share).

### One-time actions are commands

`archive_drop`, `rotate_signing_key` and `token.signing_key_rotation_grace_period` left
`hearth.yaml`, and a file with one of them is refused. Remove them. To delete a realm for good,
remove it from the file, reload, and run
`hearth realm delete <name> --url https://auth.example.com --token-env SYSTEM_TOKEN`. To rotate a signing
key, run `hearth realm rotate-signing-key <name> --grace-period 7d` with the same two options. A rotation that the file asked for
before the upgrade is not repeated. See
[Config-Driven Data Migration](./config-migration.md#signing-key-rotation).

`migrate_from`, `copy_from` and `migrate` of a realm left the file too, and a file with one of them
is refused. What to do depends on the move:

- **It is finished** (the console shows it as completed under **Migration History**): remove the keys.
- **It is not finished, or has not started:** either start 4.18.7 with the file until the console
  shows the move as completed, and upgrade then. Or remove the keys, upgrade, and run
  `hearth realm move-users <source> --to <destination>` (for `copy_from`: `copy-users`), also with
  `--url` and `--token-env`. The command
  goes on with a move that stopped half way, as long as it names the same destination.

`orgs: false` is now `--without-organizations`, and `on_conflict: skip` is `--skip-existing`. A move
needs a source realm that is suspended or no longer in `hearth.yaml`. A conflict no longer stops the
start of Hearth: the command names it. See
[Moving users between realms](./config-migration.md#cross-realm-user-migration).

### What the file check refuses

`hearth config validate` now uses the same check as the start, and both refuse more. Run it with the
new version before you upgrade. New refusals:

- a name that is written twice at one place, for example two realms with the same name;
- `applications` and `oauth_clients` in one realm: move everything under `applications`;
- an identity provider without `client_id`, `client_secret`, an endpoint or `jwks_uri` that its type
  needs;
- `type: microsoft`, which accepted every Microsoft tenant. Use `type: oidc` with your tenant, as in
  the [federation guide](./federation.md). The issuer changes with it, so the links of your users
  end, and each user links the provider again;
- a provider whose `client_id` is empty, whose endpoint is not an `http` or `https` URL, or whose
  Microsoft endpoint names `common`, `organizations` or `consumers` instead of your tenant;
- a role name with a character other than letters, digits, `.`, `_` and `-`, a group without a name,
  and two groups with the same slug. Without a `slug` it comes from the name: `Ops Team` and
  `ops team` are the same;
- a seed user whose address, name, password or role is not accepted. The start left out such a user
  before, with a line in the log;
- a claim mapping that fills `roles` or `groups` from a constant, an attribute or another list. Put
  such a value into a claim with another name;
- the keys `oidc.enforce_nonces` and `oidc.require_pkce_for_confidential_clients`, which had no
  effect: remove them;
- a `server.bind_address` that is a name and not an IP address, a `server.default_realm` that the
  file does not declare (without a `realms` block only `default` is accepted), and a `security.dpop_nonce_secret` or `security.key_encryption_key` that is
  not 64 hex characters;
- a `max_age_days` above `36500`, and a session timeout, a duration or an Argon2 cost above its
  limit. If passwords must never expire, leave `max_age_days` out.

## Cluster upgrades

A release that changes the Raft log format, the peer transport or
the messages between nodes needs a full-cluster restart, not a rolling upgrade: an older and a
newer node cannot work together. The `CHANGELOG.md` entry of such a release says so. Before a full-cluster
restart, copy each node's whole data directory (including `raft.db`) aside, so that you can roll
back.

### Request timeout of a cluster

A node with a `cluster:` section does not start when `operational.request_timeout_secs` is not
more than 3 s longer than `cluster.write_timeout_ms`. The defaults (30 s and 10 s) fit. Change
your file before the upgrade in two cases:

- `request_timeout_secs` is 13 or less, with the default write bound: set it to at least `14`.
- `write_timeout_ms` is 27000 or more and `request_timeout_secs` is not set: set
  `request_timeout_secs` too.

`hearth config validate` on the new version names the smallest value for your file.

### Upgrading a cluster from v6 to v7

Do not upgrade one node at a time. A node with v6 cannot read some records that a node with v7 writes,
for example the session of a person who signed in through a provider.

1. Stop every node.
2. On each node, copy the whole data directory aside, then install the new binary.
3. Start all nodes, and wait until `/readyz` answers `200` on each.
4. Run `hearth config reload` once on each node. A cluster does not apply a `hearth.yaml` again that it
   applied on v6, so the new setting `passkey_prompt` is missing until the leader reloads the file. Without
   this step nobody sees the page that offers a passkey after a sign-in.

Signing keys, sessions and tokens stay valid. To go back, stop all nodes, put every copy back and start
all of them on v6. What was written on v7 is lost then.

A cluster that still runs 4.18.7 or v5 goes to v7 with the same steps, in one go. Read the notes of the
versions between, too.

### Upgrading a cluster from v5 to v6

v6.0.0 changes the message with which a node hands its audit events to the leader. Do not upgrade
one node at a time. A cluster with both versions can report that it is ready and still answer
requests, but a node cannot hand its audit events to a leader of the other version. Those events,
and changes that need them, then fail.

1. Stop every node.
2. On each node, copy the whole data directory aside, then install the new binary.
3. Start all nodes, and wait until `/readyz` answers `200` on each.

Signing keys and tokens stay valid. To go back, stop all nodes, put every copy back and start all
of them on v5. What was written on v6 is lost then.

### Upgrading a cluster to conditional writes

The release after v4.18.7 adds a Raft command, the conditional batch write. An older node cannot
read it: once a newer leader sends one, replication to that node stops until the node is
upgraded. Stop all nodes, upgrade all of them, then start them. A rollback after the first such
write needs the copied data directories.

<a id="cluster-purged-log-upgrade"></a>

### Upgrading a cluster whose Raft logs were purged

Releases up to v1.6.11 kept the Raft state machine's applied index and the cluster membership **in
memory only**. Once a node's log has been purged, neither can be recovered from its data directory:
the older build cannot restart such a node, and the new build refuses to start it (`this node's
Raft log is purged through index N but its data directory holds no persisted applied state …`).
Do not re-seed such a node by moving its data directory aside and starting it empty: the data
directory holds `raft.db`, so the node forgets its Raft vote, which Raft's safety proof does not
allow for ([CONSISTENCY.md](https://github.com/hearth-auth/hearth/blob/main/docs/dev/CONSISTENCY.md) G9). In the full-cluster restart this release
requires, every node is in that state at once anyway, so there is no leader: rebuild the cluster
from a backup.

> **Stopping the old cluster is one-way.** A purged node cannot restart on **either** build, so
> once you stop the nodes in step 2 the old cluster cannot be started again, and putting its data
> directories back does not bring it back. The only rollback is to rebuild a cluster of the
> **older** build from the same backup, by the same offline procedure (steps 4–6 with the older
> binary and its own `hearth backup restore`, into new empty directories). An older restore refuses
> the system realm, so that rebuild restores `pre-upgrade.hearth-backup` only and has no
> operator-console account. Such a cluster works until its logs are purged again, and then has the
> same restart problem.

> **Restore offline, before the new cluster first starts.** Realms come from `hearth.yaml`:
> `POST /admin/realms` answers `405`, and at every start-up the server creates each declared realm
> that is missing — with a **new** id and a **new** signing key. A restore into a cluster that has
> already started therefore finds each realm's name taken by another id, and refuses the realm
> before it writes anything (exit code `2`). Restoring into an empty data directory before the
> first start avoids this: start-up then finds each realm already there, under its archived id.

**What the rebuild does not bring back.** Read this before you schedule the window:

- **The system realm — unless you export it separately.** It holds every **operator-console
  account**, the grants and API tokens issued in the system realm (for example the system token
  used below) and the system realm's signing key. This release restores it: `hearth backup
  restore` imports the system realm from any archive that carries it, and operators then sign in
  at `/ui/admin/login` with their original passwords and second factors (see the
  [Backup guide](./backup.md#restoring-the-system-realm)). But the archive must carry it, and the
  **v1.6.11 HTTP export in step 1 does not** — no `POST /admin/backup` before this release included
  the system realm. Step 2 therefore takes it separately, offline, with this release's binary. A
  CLI `hearth backup create` without `--realm`, and a `POST /admin/backup` made by a system-realm
  caller **on this release**, both include it. Without it the rebuilt cluster has no
  operator-console account, and no setup URL is issued, because a restored store holds realms. Make a
  new administrator with `hearth admin create`
  ([No administrator can sign in](./disaster-recovery.md#no-administrator-can-sign-in)). Until then,
  tenant realms' own admins and
  API tokens keep working against `/admin` with their realm's `X-Realm-ID`, but the cluster
  endpoints (`/admin/cluster/*`) need a system-realm token.
- **Sessions.** They are never exported. Every token bound to a session — every user's access and
  refresh token — stops validating, so **every user signs in again**.
- **Tokens revoked after the backup.** The archive carries the revocations that existed when it was
  made. A token without a session (for example a `client_credentials` access token) that was revoked
  later validates again until it expires. Revoke it again, or rotate that realm's signing key after
  the rebuild (default rotation stops every token signed with the old key at once; see the [DR guide](./disaster-recovery.md#post-incident-signing-key-rotation)).
- **Audit events**, unless the export passes `include_audit=true` (below does).

The [Backup guide](./backup.md#what-a-backup-does-not-carry) lists the rest.

**Keep `HEARTH_BACKUP_PASSPHRASE`, `HEARTH_MASTER_KEY` and the key-encryption key.** The export
wraps the archive's data key with the exporting node's `HEARTH_BACKUP_PASSPHRASE`, and
`hearth backup restore` unwraps it with the `HEARTH_BACKUP_PASSPHRASE` in its own environment (or a
prompt). With any other value the restore cannot read the archive at all and writes nothing — `--allow-missing-signing-key` does not change that, and the HTTP
restore has no such override. The same variable is the new store's host key, and every node of a
cluster must share one value anyway: run the restore and the new cluster with the old cluster's
`HEARTH_MASTER_KEY`, and with a `hearth.yaml` that carries its `security.key_encryption_key`.

1. **Before stopping anything**, stop client writes (a maintenance window) and take a backup from
   the leader over HTTP, with a **system-realm** token (only the system realm may export every
   realm — a realm-scoped admin token exports its own realm only) and the system realm's nil UUID
   as `X-Realm-ID`. Mint the token in the **admin console** at the public address (every node
   accepts it): sign in at `/ui/admin/login`, open **API Tokens** (`/ui/admin/api-tokens`), pick a lifetime that covers
   the export (up to 60 minutes) and confirm with your password and second factor
   ([System-realm tokens](./clustering.md#system-realm-tokens)). The cluster keeps running, so
   this step is still reversible:

   ```bash
   read -rs SYSTEM_TOKEN   # paste the token from the console page
   curl -fsS -X POST -H "Authorization: Bearer $SYSTEM_TOKEN" \
     -H "X-Realm-ID: 00000000-0000-0000-0000-000000000000" \
     "https://10.0.0.1:8420/admin/backup?include_audit=true" -o pre-upgrade.hearth-backup
   hearth backup verify --input pre-upgrade.hearth-backup
   hearth backup sign --input pre-upgrade.hearth-backup --key-file /etc/hearth/backup-signing.pem
   ```

   The token needs the `hearth.admin` and `hearth.export` capabilities. Check the archive lists
   every tenant realm (`hearth backup inspect --input pre-upgrade.hearth-backup`); see the
   [Backup guide](./backup.md) for signing (the restore refuses an unsigned archive).

   **The console has no API Tokens page before this release.** A cluster still running v1.6.11
   has no production way to mint a system-realm token online, and `hearth admin token` needs the
   node stopped and refuses a cluster node's store — and stopping is one-way here. On v1.6.11,
   or whenever you have no token, skip this export and take the offline one instead: in step 3,
   export **every** realm (drop `--realm …`, add `--include-audit` and write
   `--output pre-upgrade.hearth-backup`). That one archive then carries the system realm too, so
   step 4 runs only the first restore.
2. **Stop every node** — one-way, see above — and **move each node's data directory aside** (keep
   it, for investigation and for step 3; do not delete it):

   ```bash
   # on every node
   systemctl stop hearth
   mv /var/lib/hearth/data /var/lib/hearth/data-pre-upgrade
   ```

   Moving it aside is what makes the copy in step 5 land in an **empty** directory. A node must not
   start on the new store with any of the old one's files still under it: the old `raft.db` (the
   Raft log and vote, `{storage.data_dir}/raft.db`), WAL segments or SSTs left next to the copied
   store make the node refuse to start or replay old state — differently on each node.
3. **Install the new binary on every node, and export the system realm.** On the node that was
   the leader in step 1, export the system realm from its moved-aside data directory with the
   **new** binary, the old cluster's `HEARTH_MASTER_KEY` and its `hearth.yaml` (for
   `security.key_encryption_key`). Work on a copy so the original stays untouched:

   ```bash
   export HEARTH_MASTER_KEY=...   # the old cluster's value
   cp -a /var/lib/hearth/data-pre-upgrade /var/lib/hearth/data-export-copy
   hearth backup create \
     --data-dir /var/lib/hearth/data-export-copy \
     --config /etc/hearth/hearth.yaml \
     --realm 00000000-0000-0000-0000-000000000000 \
     --sign-key /etc/hearth/backup-signing.pem \
     --output system-realm.hearth-backup
   hearth backup inspect --input system-realm.hearth-backup   # lists one realm: `system`
   ```

   Skip this only if you accept rebuilding without operator-console access (see above).
4. **Restore offline into one new, empty data directory**, on one node, with the new binary, the
   old cluster's `HEARTH_MASTER_KEY` in the environment and the new cluster's `hearth.yaml` (its
   `security.backup.verify_key` must match the key the archives were signed with). `mkdir`
   without `-p` fails if the directory already exists, so the restore cannot land on old files:

   ```bash
   export HEARTH_MASTER_KEY=...   # the old cluster's value
   mkdir /var/lib/hearth/data-new
   hearth backup restore \
     --input pre-upgrade.hearth-backup \
     --config /etc/hearth/hearth.yaml \
     --data-dir /var/lib/hearth/data-new
   hearth backup restore \
     --input system-realm.hearth-backup \
     --config /etc/hearth/hearth.yaml \
     --data-dir /var/lib/hearth/data-new
   chown -R hearth:hearth /var/lib/hearth/data-new   # the user that runs the service
   test ! -e /var/lib/hearth/data-new/raft.db && echo "no raft.db: OK"
   ```

   Exit `0` means every record restored; read any conflicts and errors it prints before going
   on. The second restore ends with `System realm: N operator-console account(s) restored; …`;
   the first one warns that its archive does not contain the system realm, which is expected
   here. `hearth backup restore`
   writes only the store, never a Raft log, so a directory it restored into while empty holds no
   `raft.db`. Do **not** start `hearth serve` on it yet.

   To check the new cluster with `/admin/cluster/status` in step 6, mint a system-realm token in
   the **leader's** admin console once the cluster is up (`/ui/admin/api-tokens`, password and
   second factor): its session and audit record go through Raft, so the token validates on every
   node. If you would rather hold the token before any node starts, mint it **now**, into this
   directory, before step 5 copies it: every node then starts from the same session and audit
   record. It lives at most one hour:

   ```bash
   SYSTEM_TOKEN=$(hearth admin token --data-dir /var/lib/hearth/data-new \
     --config /etc/hearth/hearth.yaml --user ops@example.com --ttl 1h)
   ```

   `--user` is an operator-console account from the restored system realm holding `realm.admin`.
   Minting with the CLI after the copy, on one node, would put the record on that node only
   ([System-realm tokens](./clustering.md#system-realm-tokens)).
5. **Copy that directory to every node** before any node starts, into the path each node's
   `storage.data_dir` names — which step 2 emptied. Create it fresh so the copy cannot merge into
   leftovers, then copy:

   ```bash
   for node in node2 node3; do
     ssh "$node" 'mkdir /var/lib/hearth/data'   # fails if step 2 was skipped on that node
     rsync -a /var/lib/hearth/data-new/ "$node":/var/lib/hearth/data/
   done
   # the restoring node itself: copy it too, so data-new stays as the reference copy
   mkdir /var/lib/hearth/data
   rsync -a /var/lib/hearth/data-new/ /var/lib/hearth/data/
   ```

   Every node must start from the **same bytes**. Do not run the restore once per node: each run
   builds a fresh store and writes its own random keys and timestamps, so the nodes would start
   with different state. Because each target directory is new, it holds exactly the restored store
   and no `raft.db`, so each node starts a fresh Raft log on top of identical state. (Plain
   `rsync -a` deletes nothing at the destination. If you must reuse a directory instead of creating
   it, `rsync -a --delete` removes what the source lacks — but moving the old directory aside is
   the procedure; `--delete` also removes whatever you meant to keep.)
6. **Start every node** with the new binary and a `hearth.yaml` that declares **the same realm
   names** as before (start-up archives a realm the file does not declare). The cluster
   bootstraps as a new cluster does ([Clustering guide](./clustering.md)); start-up finds every
   realm already present under its archived id and signing key. Run the
   [post-restore checks](./disaster-recovery.md#test-restore-drill-checklist).
7. **Re-open client traffic.** Users sign in again (sessions were not restored); relying parties'
   cached JWKS stays valid, because every realm kept its signing key.

> **What the test suite covers, and what it does not.**
> `tests/cluster_three_node_control_coherence.rs::a_cluster_seeded_from_one_offline_restored_directory_serves_it_on_every_node`
> runs the core of steps 4–6 with the real binary: `hearth backup create` of a store (unfiltered,
> so the system realm is in it), `hearth backup restore` into a new empty directory with one shared
> `HEARTH_MASTER_KEY` and no KEK file, a check that no `raft.db` was written, copies into three new
> directories, and a three-node cluster started on them followed by realm reconciliation on the
> leader. It asserts every node holds the realm under its archived id and the operator account,
> and validates a token the leader signs. It does **not** cover: `hearth serve` processes (the
> nodes are in-process cluster engines), a store or an HTTP export written by v1.6.11, the
> system-realm export of step 3 from a stopped node's directory, or the `rsync` copy itself.

For releases that do not change the Raft log format, upgrade a Raft cluster (3 or 5 nodes) with
minimal service interruption as follows:

> A node's cluster state (its role and health) is inspected over HTTP via
> `GET /admin/cluster/status`, which requires cluster-admin credentials. It returns `503` when the
> server is running in single-node mode. `hearth cluster members list` shows the voters and
> learners. See the [Clustering guide](./clustering.md).

1. **Take a backup** from the leader node as described in the [pre-upgrade checklist](#pre-upgrade-checklist).

2. **Identify the current leader.** Query each node — exactly one reports `"role": "leader"`. The
   call needs a system-realm token: mint one in the admin console at `/ui/admin/api-tokens`
   ([System-realm tokens](./clustering.md#system-realm-tokens)). It lives at most an hour; mint a
   new one if the upgrade outlasts it. The nodes must accept their own address as a host name:
   put it into `security.allowed_hosts`. If a company CA signed the HTTPS certificate, add
   `--cacert <file>` to each `curl` call.

   ```bash
   curl -fsS -H "Authorization: Bearer $SYSTEM_TOKEN" \
     -H "X-Realm-ID: 00000000-0000-0000-0000-000000000000" \
     https://10.0.0.1:8420/admin/cluster/status | jq '{role, term, last_applied_index}'
   # → { "role": "leader", "term": 4, "last_applied_index": 10432 }
   ```

3. **Upgrade followers first, one at a time.** Stop the binary on a follower, install the new binary,
   start it, then confirm it has rejoined and caught up before moving to the next node. Compare the
   follower's `last_applied_index` against the leader's — it should converge to within a few entries:

   ```bash
   curl -fsS -H "Authorization: Bearer $SYSTEM_TOKEN" \
     -H "X-Realm-ID: 00000000-0000-0000-0000-000000000000" \
     https://10.0.0.2:8420/admin/cluster/status | jq '{role, term, last_applied_index}'
   # → { "role": "follower", "term": 4, "last_applied_index": 10429 }
   ```

   > **Peer health only populates on the leader.** The `peers[].is_healthy` field is derived from the
   > leader's replication map. When queried on a *follower*, every peer reports `is_healthy: false`.
   > This is expected and is not a sign of a degraded cluster — judge follower health by querying the
   > **leader**, or by each node's own `role` and `last_applied_index`.

4. **Upgrade the leader last**, as in step 3. When it gets `SIGTERM` it hands the leadership to a
   follower before it stops, so reads go on and writes wait in general less than a second. You can
   also step it down yourself first:

   ```bash
   curl -fsS -X POST -H "Authorization: Bearer $SYSTEM_TOKEN" \
     -H "X-Realm-ID: 00000000-0000-0000-0000-000000000000" \
     https://10.0.0.1:8420/admin/cluster/transfer-leadership
   # → { "new_leader_id": 2, "exact_target": false }
   ```

   The request returns `409` if the node you sent it to is not the current leader. Do **not** send a
   `target_node_id`: the underlying Raft library has no targeted-transfer API, so a body naming one
   is refused with `422` and leadership does not move. The response's `new_leader_id` reports which
   voter won the election; `exact_target` is deprecated and always `false`.

5. **Verify** every node is on the new version, exactly one node reports `"role": "leader"`, and all
   nodes agree on `term`.

> **WAL format constraint in cluster upgrades:** All nodes must run a binary that can read the current WAL format version. Do not downgrade any node to a binary that cannot read the version written by the cluster leader. If a rollback is needed after a cluster upgrade, follow the restore-from-backup path on every node.

---

## Related guides

- [Backup and Restore Guide](./backup.md) — archive format, CLI reference, scheduled-backup recipes
- [Disaster Recovery Guide](./disaster-recovery.md) — WAL corruption, Raft divergence, full-restore procedures, and rollback after catastrophic failure
- [Clustering Guide](./clustering.md) — Raft cluster setup, peer configuration, certificate management
- [Security Hardening Guide](./security-hardening.md) — TLS, token TTLs, signing-key rotation
