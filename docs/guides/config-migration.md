# Config-Driven Data Migration

Hearth tracks a secrets-stripped snapshot of `hearth.yaml` in the WAL after each successful startup. On the next boot it diffs the new config against that snapshot and automatically performs the data operations that a changed setting needs. One-time actions, such as moving users or rotating a signing key, are commands.

This page covers every migration type the engine handles.

---

## Soft-Delete Model

Removing a realm slug from `hearth.yaml` **does not hard-delete it**. Hearth sets the realm's status to `Archived` and preserves all data indefinitely.

```
hearth.yaml removes "legacy" slug
  → realm.status = Archived
  → all users, sessions, OAuth clients, audit events preserved
  → realm visible in Admin UI with "Archived" badge
```

Re-adding the same slug later **restores** the realm exactly as it was. The slug is the permanent identity of a realm — Hearth will never create a second realm with the same slug while an archived one exists.

To delete an archived realm's data for good, run the command where it reaches the server, or click "Delete permanently" in the Admin UI. The command needs a token for the system realm: make one in the admin console under **API Tokens**, `/ui/admin/api-tokens` ([System-realm tokens](./clustering.md#system-realm-tokens)).

```bash
read -rs HEARTH_ADMIN_TOKEN && export HEARTH_ADMIN_TOKEN   # a system-realm token from the console
hearth realm delete legacy --url https://auth.example.com --token-env HEARTH_ADMIN_TOKEN
```

The command refuses a realm that is still in use. Only a backup brings the data back.

---

## Cross-Realm User Migration

Two commands bring the users of one realm to another realm. They call the admin API of the running server, and only an administrator of the system realm may use them.

```bash
hearth realm move-users legacy-portal --to new-portal --url https://auth.example.com --token-env HEARTH_ADMIN_TOKEN
hearth realm copy-users production --to staging --without-organizations --url https://auth.example.com --token-env HEARTH_ADMIN_TOKEN
```

| Command | The source realm |
|---------|------------------|
| `move-users` | Must stand still: suspended, or archived because `hearth.yaml` no longer names it. The moved users are deleted there. |
| `copy-users` | May be in use, and stays as it is. |

| Option | Meaning |
|--------|---------|
| `--without-organizations` | Copy nothing that belongs to an organization. |
| `--skip-existing` | Go on without the users whose address or user ID exists in the destination realm. They stay in the source realm. Without this option such a user stops the command before anybody is moved, and the command names the addresses. |

The user quota of the destination realm (`quotas.max_users`) counts for both commands: a user for whom there is no room stays in the source realm, and the command names the user. The 90 days in which the address of a deleted user is reserved do not count, because a moved user is not a new account. So users who went to the wrong realm can move back at once.

### Moving a realm step by step

1. Make a backup.
2. Declare the destination realm in `hearth.yaml` with everything that the users need there (see "Roles, groups, permissions and organizations"), and run `hearth config reload`.
3. Take the source realm out of `hearth.yaml` and run `hearth config reload`, which archives it. Or suspend it with `POST /admin/realms/{id}/suspend`. From now on nobody can sign in to it, so that no change to a user gets lost during the move.
4. Run `hearth realm move-users <source> --to <destination>` with `--url` and `--token-env` as above.
5. If the command names users who did not move, solve the reasons and run it again. The exit code is 0 only when nobody is left.
6. The source realm stays archived or suspended. When you no longer need it, delete it with `hearth realm delete <source>` (also with `--url` and `--token-env`).

A move out of a realm that is in use is refused by the server. When somebody resumes the realm during the move, the move stops, and the users who have not moved stay complete in the source realm.

### When a command is interrupted

The server works in rounds of at most 100 users, and the command calls it again until everybody is done. When the command or the server stops, run the same command again: it goes on where it stopped. A user is never moved or copied twice. Until that run is finished, do not change the users in the destination realm: a copy that was not complete is removed and written again.

Until the move of a user is complete, the account in the source realm is the account. It is deleted only when the account and the access of the user are in the destination realm. When a write fails, or somebody changed the user in the source realm during the copy, Hearth removes the unfinished copy from the destination realm and names the user with the reason. An account that was already in the destination realm is never changed. This also applies when the destination organization is suspended or full. When a restore of the source or the destination realm did not finish, the command is refused until the restore is finished or the realm is unsuspended.

When Hearth stops between the copy and the removal, or only the removal failed, the account is in both realms until you run the command again. **From the copy on, the account in the destination realm counts, with its password and second factors.** A password that was changed later in the source realm is lost. The next run removes the account from the source realm and names the user. It also disables the account in the destination realm if it is disabled in the source realm, and names each access that only the source realm gave.

A move that stopped half way belongs to its destination: a move or copy to another realm is refused until the same command has run again.

The page **Migration History** of the console lists the moves and copies with their results, and the audit log of the destination realm has an event for each round.

### Roles, groups, permissions and organizations

Before the migration, give the destination realm the organizations, roles, groups and permissions that the users of the source realm have. Hearth copies the assignments of each user, and does not create these records.

| Access of the user in the source | Copied to |
|----------------------------------|-----------|
| Organization membership | The organization with the same slug |
| Role, in the realm or in an organization | The role with the same name, when it gives the same permissions |
| Group membership | The group with the same slug, when it gives the same permissions |
| Permission given directly to the user | The same permission |

"The same permissions" counts everything that a role gets from its parent roles, and everything that a group gets from its roles and parent groups. A role or group that gives more or less in the destination realm is not the same one.

Organizations are matched by the slug alone. The command names each pair with the names of both organizations: check that they are the same customer. With `--without-organizations`, nothing that belongs to an organization is copied.

When the destination realm does not have one of these records:

- **A move** does not start for this user. The account stays in the source realm, and the destination realm has nothing of it. The command names the user ID and what is missing. Add what is missing and run the command again.
- **A copy** goes on, and the command names what each user did not get.

**Administrator rights are never carried over.** A role, group or permission that gives them is only named by the command, and the account still moves. Name the administrators of the source realm again in the destination realm before the move.

### What a move does to the source account

`move-users` deletes each moved user from the source realm in the same way as a deletion in the admin console: the sessions and refresh tokens of the user in the source realm end, and the audit log of the source realm has a `user_deleted` event. The user signs in again in the destination realm. `copy-users` changes nothing in the source realm.

These things of a user are not copied, and a move deletes them with the account. The command names them for each user:

| Not copied | What to do |
|------------|------------|
| Links to outside sign-in providers | The user links the account again after the first sign-in. A user with no password and no passkey can sign in with a link by e-mail, when the destination realm allows it (`allowed_auth_methods`). If not, add the same provider to the destination realm. The command has a line of its own for each of these users. |
| Agents that the user owns | Create the agent again in the destination realm. It gets new credentials. |
| Roles, groups and permissions that give administrator rights | Give them again in the destination realm. |
| The identifier of the user in a user directory (SCIM) | Let the directory send the user again to the destination realm. |
| Consents to applications | Each application asks for the consent again. |

Sessions do not come along either; the command does not name them. Applications, webhooks, roles, groups and organizations belong to a realm, not to a user: set them up in the destination realm before the move.

To see what a move will leave out, run `copy-users` against a server with a copy of the data directory first.

### A move in a cluster

A cluster refuses both commands, whatever the number of nodes. A server whose data directory holds a `raft.db` does too.

Do the move on one node alone, from a backup, and build the cluster again from its store. Sign-in is not possible during this time.

1. Stop client writes and take a backup of the running cluster with every realm and the system realm.
2. Stop every node. Keep the old data directories, and do not start a node on them again after step 6.
3. Restore the backup into a new, empty data directory on one node (`hearth backup restore`).
4. Start that node with the new `hearth.yaml`, but without the `cluster:` section, and run `hearth realm move-users` against it until nobody is left.
5. Stop the node and copy its data directory to the new, empty data directory of every other node. It must not hold a `raft.db`.
6. Put the `cluster:` section back and start all nodes.

A backup does not carry everything, and the restore needs the same keys. Read [the steps for a rebuild from a backup](upgrading.md#upgrading-a-cluster-whose-raft-logs-were-purged) before you start: the commands and what does not come back are the same.

---

## Signing Key Rotation

A rotation is an action, not a setting, so it is a command:

```bash
hearth realm rotate-signing-key production --grace-period 7d \
  --url https://auth.example.com --token-env HEARTH_ADMIN_TOKEN
```

1. The server creates a new Ed25519 key, and a new RS256 ID-token key if the realm has one. New tokens are signed with it at once.
2. The JWKS endpoint serves the old and the new key for the grace period, and tokens of the old key stay valid.
3. After the grace period the old key is gone.
4. The rotation is in the realm's audit log as a `realm_updated` event with `metadata.action = "rotate_signing_key"`.

For a planned rotation, use the longest refresh-token lifetime of the realm (`7d` by default). A shorter time signs out every session with an older refresh token.

For a **stolen** key, use `--grace-period 0s`: the old key stops working at once, and Hearth refuses every access and refresh token that it signed. Apps must send their users to Hearth again. The sign-in session in the browser stays, because the realm key does not sign it: whoever still has one gets new tokens without a password. See the [Disaster Recovery Guide](./disaster-recovery.md#post-incident-signing-key-rotation).

Each run of the command rotates the key once.

---

## Host-Key (Master-Key) Rotation

Hearth uses envelope encryption:

```
HEARTH_MASTER_KEY
  └─ encrypts the KEKs in hearth.keys
       └─ encrypts per-file DEKs
            └─ encrypts file data
```

The KEK in `hearth.keys` is the storage key. One storage key covers every realm: it is not a
boundary between tenants.

A new master key also brings a new storage key. Hearth writes every file of the store again under it
and then removes the old one from `hearth.keys`. After that, the old master key opens nothing that
Hearth wrote later, also not together with an old copy of `hearth.keys`.

The rotation needs one restart. Afterwards the server works as usual while it writes the files again in
the background. This costs the time and the free disk space of one full compaction: as much free
space as all SST files together. In a cluster, each node has its own `hearth.keys`. Rotate one node
after the other: nodes with different master keys work together.

1. Make a backup (see the [Backup guide](./backup.md)).
2. Stop Hearth. Make a new key, and keep the old one as the previous key:
   ```bash
   export HEARTH_PREVIOUS_MASTER_KEY="$HEARTH_MASTER_KEY"
   export HEARTH_MASTER_KEY="$(openssl rand -hex 32)"
   ```
   These lines set the variables of one shell. Put both values where your service reads its
   environment from, and the new key in your secrets manager. Without the new key, nobody can read
   the store.
3. Start Hearth. It logs `the master key changed`.
4. Wait until it logs `every file is under the new storage key`. With `metrics.enabled`, you can also ask
   for the number of old storage keys. It must be `0`:
   ```bash
   curl -s http://127.0.0.1:8420/metrics | grep '^hearth_storage_old_keys '
   ```
5. Remove the previous key from the environment. The next start does not need it, also when step 4
   is not finished yet:
   ```bash
   unset HEARTH_PREVIOUS_MASTER_KEY
   ```
6. Destroy the old master key after you no longer need the old copies that it opens. A raw copy or
   disk snapshot of the data directory from before the rotation stays readable with the old key. A
   backup archive does not need the master key.

With a wrong `HEARTH_PREVIOUS_MASTER_KEY`, or without it, the start is refused and changes nothing on
the disk. A crash at any step is safe: start again with the same two values.

If step 4 does not finish, the log says why. With too little free disk space
(`SST files were not merged`), Hearth keeps the old storage key and tries again at every periodic compaction and at every start.
If the log then still names `hearth.wal` (`this file still needs the old storage key`), restart Hearth once. If
`raft.db` or a file in `raft-snapshots` is named although this node no longer runs in a cluster, the old
key stays until you move that file away.

---

## Key-Encryption-Key (`HEARTH_KEK`) Rotation

`HEARTH_KEK` (or `security.key_encryption_key`) wraps the keys that Hearth keeps in its store:

- the global and realm signing keys, and the retiring keys,
- the SAML signing keys and the RS256 ID-token keys,
- per realm: the MFA data key, the DPoP nonce secret and the audit chain key,
- per realm: each identity provider (with its client secret and Apple private key) and each webhook
  (with its signing secret).

One KEK covers every realm. A rotation wraps each of these again under the new KEK. They
keep their values: tokens, the JWKS, SAML metadata, enrolled TOTP factors, the audit
chain, provider sign-ins and webhook signatures do not change.

Earlier versions did not wrap identity providers and webhooks. The first start of this version with a
KEK wraps the ones it finds and logs how many. Backups and copies of the data directory that were made
before still hold them without this wrap (the store's own encryption covers them).

The KEK protects against somebody who reads the disk, not against somebody who can write to it: a
provider or webhook that lies in the store without the wrap is still accepted, and wrapped at the
next start.

The rotation needs one restart. It is supported on a single node only: in cluster mode Hearth
refuses to start with `HEARTH_PREVIOUS_KEK` set.

1. Make a backup (see the [Backup guide](./backup.md)).
2. Generate a new KEK: `openssl rand -hex 32`.
3. Stop Hearth.
4. Set `HEARTH_KEK` to the new value. If the KEK is in `security.key_encryption_key`, put the
   new value there, or set `HEARTH_KEK` (it takes precedence).
5. Set `HEARTH_PREVIOUS_KEK` to the old value.
6. Start Hearth. Before it opens the engines, it wraps every stored key that does not open
   under the new KEK again, and it logs `key_encryption_key rotated` with the number of keys.
7. Remove `HEARTH_PREVIOUS_KEK` from the environment. At the next start, Hearth logs a
   warning while it is still set.
8. Destroy every copy of the old KEK after you no longer need the raw copies or disk snapshots of the
   data directory from before the rotation. Only these need it: a backup archive does not.

Hearth decrypts every key before it writes one, so a wrong `HEARTH_PREVIOUS_KEK` makes startup
fail and changes nothing. A crash during step 6 is safe: start again with the same two
values, and Hearth wraps the keys that are still under the old KEK.

If you change `HEARTH_KEK` without `HEARTH_PREVIOUS_KEK`, startup fails before Hearth reads a
key, and the error names `HEARTH_PREVIOUS_KEK`.

On a single node, `HEARTH_KEK` and `HEARTH_MASTER_KEY` can change in the same start, each with its previous key.

A backup archive does not depend on the KEK: a restore wraps the keys under the `HEARTH_KEK` that is set
where it runs.

---

## Argon2id Cost Changes

Changing `password_memory_cost` or `password_time_cost` — globally under `auth:` or per-realm — takes effect **lazily**:

- Existing credential hashes are **not** bulk-migrated.
- On each user's next successful login, Hearth detects the cost mismatch, verifies the password, and rehashes it at the new cost in a single atomic write.
- No downtime, no migration window, no admin intervention required.

The global settings serve as defaults; per-realm values override them:

```yaml
auth:
  password_memory_cost: 65536    # global default (64 MiB)
  password_time_cost: 3

realms:
  high-security:
    password_memory_cost: 131072 # 128 MiB — override for this realm
    password_time_cost: 4
```

---

## Orphaned Realms

If a realm is archived while it still has users, Hearth:

1. Emits a structured `WARN` log entry at startup identifying the realm and user count.
2. Continues startup normally — orphaned realms are **never** a startup blocker.
3. Displays a recovery banner in the Admin UI on the realm's detail page.

From the Admin UI an operator can:
- Get the whole `hearth realm move-users` or `hearth realm delete` command for this server on the Migrations page. The page refuses a destination realm that does not exist or is not active.
- Click "Delete permanently" to hard-delete the orphaned realm and all its data.

---

## Config Snapshot and Diff Engine

After each successful startup Hearth writes a secrets-stripped snapshot of the active configuration to the WAL under the key `config:snapshot:latest`. Secrets (passwords, API keys, client secrets) are stripped before writing — the snapshot is safe to inspect.

On the next boot the diff engine compares the new config against the snapshot and emits a `ConfigDiff` variant for every detected change. Each variant is handled by a dedicated migration handler:

| Change detected | Handler |
|-----------------|---------|
| Realm slug added | Restore archived realm or create new |
| Realm slug removed | Archive realm (soft-delete) |
| `password_memory_cost` changed | Mark realm for lazy rehash |

The `ConfigDiff` enum is exhaustive — the Rust compiler enforces that every variant has a handler, preventing silent no-ops when new migration types are added.
