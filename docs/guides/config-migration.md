# Config-Driven Data Migration

Hearth tracks a secrets-stripped snapshot of `hearth.yaml` in the WAL after each successful startup. On the next boot it diffs the new config against that snapshot and automatically performs any required data operations — no manual admin steps, no CLI flags, no scheduled jobs.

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

To permanently destroy an archived realm's data, either:
- Add `archive_drop: true` to its YAML entry before removing the slug, **or**
- Click "Delete permanently" in the Admin UI after it is archived.

---

## Cross-Realm User Migration

Declare `migrate_from` on the **destination** realm (the one that should receive users). Hearth runs the migration on the next boot automatically.

```yaml
realms:
  new-portal:                    # destination
    migrate_from: legacy-portal  # source slug
    migrate:
      orgs: true                 # default: true — organization memberships and roles
      on_conflict: error         # "error" (default) | "skip"
```

### Move vs. Copy

| Key | Source after migration |
|-----|----------------------|
| `migrate_from` | Archived automatically |
| `copy_from` | Remains Active |

```yaml
realms:
  replica:
    copy_from: production        # source stays Active
    migrate:
      orgs: false
      on_conflict: skip
```

Each source, destination and kind (move or copy) runs once. After a copy to one realm, a later start can copy or move the users of the same source to another realm: replace the `copy_from` entry, because one start serves one destination. A move to a realm that already got a copy finds every user there: `on_conflict` decides, so Hearth refuses to start by default.

A move or a copy runs at the start of Hearth only. A configuration reload (`SIGHUP`) of a file with an unfinished `migrate_from` or `copy_from` is refused and changes nothing. If a user could not be moved, the log of the last start names the reason: remove it and start Hearth again. To give up the move, put the source realm back into the file and remove `migrate_from` or `copy_from`.

One source realm goes to one destination realm. When two realms name the same source in `migrate_from` or `copy_from`, the configuration is refused and the message names both realms.

### Conflict resolution

| `on_conflict` | Behaviour |
|---------------|-----------|
| `error` (default) | Startup aborts if a user with the same email or the same user ID already exists in the destination. Operator must resolve manually. |
| `skip` | Conflicting users are left in the source; migration continues with the remaining records. |

### Atomicity and crash safety

The account of each user is written as an atomic batch, and a progress key (`config:migration:progress:{source}:{destination_id}:{move or copy}:{user_id}`) records how far the user has come. If Hearth stops during the migration, the next boot continues where it stopped, with each `on_conflict` setting. A user who is already in the destination is not copied again: the next boot only removes the account from the source.

The account in the source goes only when the account and the access of the user (see "Roles, groups, permissions and organizations") are in the destination. When one of them cannot be written, the user stays complete in the source, the migration is recorded as failed, an error in the log names the user ID with the reason, and the next boot tries again. This also applies when the destination organization is suspended or full. When the users of the source realm cannot be listed, nobody is migrated, the migration is recorded as failed in the same way, and the next boot tries again. When a restore of the source or the destination realm did not finish, nobody is migrated until the restore is finished or the realm is unsuspended.

An unfinished migration belongs to its destination. When `hearth.yaml` names another destination realm before the migration is finished, Hearth refuses to start and changes nothing. Either put the first destination back and start again, or remove `migrate_from` or `copy_from` and move the remaining users by hand.

### Roles, groups, permissions and organizations

Before the migration, give the destination realm the organizations, roles, groups and permissions that the users of the source realm have. Hearth copies the assignments of each user, and does not create these records.

| Access of the user in the source | Copied to |
|----------------------------------|-----------|
| Organization membership | The organization with the same slug |
| Role, in the realm or in an organization | The role with the same name, when it gives the same permissions |
| Group membership | The group with the same slug, when it gives the same permissions |
| Permission given directly to the user | The same permission |

"The same permissions" counts everything that a role gets from its parent roles, and everything that a group gets from its roles and parent groups. A role or group that gives more or less in the destination realm is not the same one.

Organizations are matched by the slug alone. The log names each pair with the names of both organizations: check that they are the same customer. With `migrate.orgs: false`, nothing that belongs to an organization is copied.

When the destination realm does not have one of these records:

- **A move (`migrate_from`)** does not start for this user. The account stays in the source realm, and the destination realm has nothing of it. The log has one warning for each of these users, with the user ID and what is missing, and the migration history shows the migration as failed. Add what is missing and start Hearth again. The user then moves as the source realm has them at that time. Until then the user signs in to the source realm. When `hearth.yaml` no longer has the source realm, that realm is archived and this user cannot sign in at all, so leave the source realm in the file until the history shows the migration as completed.
- **A copy (`copy_from`)** goes on, and the log names what each user did not get.

**Administrator rights are never carried over.** A role, group or permission that gives them is only named in the log, and the account still moves. Name the administrators of the source realm again in the destination realm before the move.

### When a move fails or stops

Until the move of a user is complete, the account in the source realm is the account. When a write fails, Hearth removes the unfinished copy from the destination realm and reports the user as failed. When Hearth stops during the copy, the next start removes the unfinished copy and starts again from the source realm as it is then. An account that was already in the destination realm is never changed.

When only the removal from the source realm failed, the account is in both realms until the next start. That start disables the account in the destination realm if it is disabled in the source realm, and the log names each access that only the source realm gave. A password that the user changed in only one of the realms in this time stays as it is in the destination realm.

### What a move does to the source account

`migrate_from` deletes each moved user from the source realm in the same way as a deletion in the admin console: the sessions and refresh tokens of the user in the source realm end, and the audit log of the source realm has a `user_deleted` event. The user signs in again in the destination realm. `copy_from` changes nothing in the source realm.

These things of a user are not copied, and a move deletes them with the account. The log names them for each user:

| Not copied | What to do |
|------------|------------|
| Links to outside sign-in providers | The user links the account again after the first sign-in. A user with no password and no passkey can sign in with a link by e-mail, when the destination realm allows it (`allowed_auth_methods`). If not, add the same provider to the destination realm. The log has a line of its own for each of these users. |
| Agents that the user owns | Create the agent again in the destination realm. It gets new credentials. |
| Roles, groups and permissions that give administrator rights | Give them again in the destination realm. |
| The identifier of the user in a user directory (SCIM) | Let the directory send the user again to the destination realm. |
| Consents to applications | Each application asks for the consent again. |

Sessions do not come along either; the log does not name them. Applications, webhooks, roles, groups and organizations belong to a realm, not to a user: set them up in the destination realm before the move.

To see what a move will leave out, run it as `copy_from` in a copy of the data directory first.

### A move in a cluster

A node with a `cluster:` section does not run `migrate_from` or `copy_from`, whatever the number of nodes. A server whose data directory holds a `raft.db` does not either. Each node logs an error at the start that names the move, and applies nothing of `hearth.yaml`: the realms stay as they are, and people still sign in to the source realm. Put the source realm back into the file and remove `migrate_from` or `copy_from`, and the next start applies the file.

Do the move on one node alone, from a backup, and build the cluster again from its store. Sign-in is not possible during this time.

1. Stop client writes and take a backup of the running cluster with every realm and the system realm.
2. Stop every node. Keep the old data directories, and do not start a node on them again after step 6.
3. Restore the backup into a new, empty data directory on one node (`hearth backup restore`).
4. Start that node with the new `hearth.yaml`, but without the `cluster:` section. Wait for `cross-realm migration finished` in the log. If it names users who did not move, add what is missing and start the node again.
5. Stop the node and copy its data directory to the new, empty data directory of every other node. It must not hold a `raft.db`.
6. Put the `cluster:` section back and start all nodes.

A backup does not carry everything, and the restore needs the same keys. Read [the steps for a rebuild from a backup](upgrading.md#upgrading-a-cluster-whose-raft-logs-were-purged) before you start: the commands and what does not come back are the same.

### `archive_drop`

```yaml
realms:
  legacy-portal:
    archive_drop: true           # permanently destroy on archive
```

When `archive_drop: true` is set and the slug is removed (or migration completes), Hearth hard-deletes the realm and all its data instead of archiving it. Use this only when you are certain the data is no longer needed.

---

## Signing Key Rotation

Setting `rotate_signing_key: true` on a realm generates a new Ed25519 signing key on the next boot:

```yaml
realms:
  production:
    rotate_signing_key: true     # consumed on the boot that applies it
```

1. A new key is generated and stored.
2. Both the old key and the new key are served in the JWKS endpoint for a grace period set by `token.signing_key_rotation_grace_period`, so existing tokens remain valid.
3. New tokens are signed with the new key immediately.
4. After the grace period the old key is retired from JWKS.
5. The rotation is recorded in the realm's audit log as a `realm_updated` event with `metadata.action = "rotate_signing_key"` and `metadata.source = "config"`.

**The default grace period is the longest refresh-token lifetime the config can
issue** — the greater of `token.refresh_token_ttl` (default `7d`) and any
per-realm `auth.token.refresh_token_ttl`. A planned rotation should not
invalidate refresh tokens that have not reached their own `exp`. Set
`token.signing_key_rotation_grace_period` to override; a value shorter than the
refresh-token TTL is honoured verbatim but logs a startup warning, because it
signs out every session holding a longer-lived refresh token.

For a **compromised** key, do not use this path: call
`POST /admin/realms/{id}/rotate-signing-key`, which revokes the retired key
immediately unless the request asks for a window. See the
[Disaster Recovery Guide](./disaster-recovery.md#post-incident-signing-key-rotation).

> **The flag is not cleared from the snapshot.** The saved config snapshot keeps
> `rotate_signing_key: true`, matching the YAML: the next boot then sees
> `true → true`, which is not a transition and does not re-rotate. Clearing it
> to `false` would make the *following* boot see `false → true` again and rotate
> a second time. Remove the key from `hearth.yaml` once the rotation has been
> applied.

---

## Host-Key (Master-Key) Rotation

Hearth uses envelope encryption:

```
HEARTH_MASTER_KEY
  └─ encrypts the KEKs in hearth.keys
       └─ encrypts per-file DEKs
            └─ encrypts file data
```

> `hearth.keys` is a realm-keyed map, but the storage engine provisions and uses only the
> **system realm's** KEK. In a shipped deployment that map holds one entry, and that one KEK
> wraps every file DEK for every realm. Rotation below iterates the map, so it is correct
> either way — but do not read "per-realm KEKs" as a per-tenant blast-radius boundary.

To rotate the master key, restart Hearth once. On a single node, the restart is a short
outage:

1. Generate a new key (32-byte random, base64-encoded).
2. Set environment variables before starting:
   ```
   HEARTH_MASTER_KEY=<new-key>
   HEARTH_PREVIOUS_MASTER_KEY=<old-key>
   ```
3. Start Hearth. On boot it:
   - Decrypts each realm KEK using `HEARTH_PREVIOUS_MASTER_KEY`
   - Re-encrypts each KEK under `HEARTH_MASTER_KEY`
   - Clears `HEARTH_PREVIOUS_MASTER_KEY` from in-process memory
4. Once startup succeeds, **remove `HEARTH_PREVIOUS_MASTER_KEY` from the environment**. It is no longer needed.

The re-encryption is atomic per KEK (WAL-backed). A crash mid-rotation is safe: partially re-encrypted KEKs are replayed on the next boot with the same two-key environment.

---

## Key-Encryption-Key (`HEARTH_KEK`) Rotation

`HEARTH_KEK` (or `security.key_encryption_key`) wraps the keys that Hearth keeps in its store:

- the global and realm signing keys, and the retiring keys,
- the SAML signing keys and the RS256 ID-token keys,
- per realm: the MFA data key, the DPoP nonce secret and the audit chain key.

One KEK covers every realm. A rotation wraps each of these keys again under the new KEK. The
keys keep their values: tokens, the JWKS, SAML metadata, enrolled TOTP factors and the audit
chain do not change. The rotation needs one restart. It is supported on a single node only:
in cluster mode Hearth refuses to start with `HEARTH_PREVIOUS_KEK` set.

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
8. Destroy every copy of the old KEK after you no longer need the backups that it opens.

Hearth decrypts every key before it writes one, so a wrong `HEARTH_PREVIOUS_KEK` makes startup
fail and changes nothing. A crash during step 6 is safe: start again with the same two
values, and Hearth wraps the keys that are still under the old KEK.

If you change `HEARTH_KEK` without `HEARTH_PREVIOUS_KEK`, startup fails before Hearth reads a
key, and the error names `HEARTH_PREVIOUS_KEK`.

A backup archive holds the stored keys wrapped under the KEK that was in use when you made
it. After you restore an older archive, start Hearth with that KEK in `HEARTH_KEK`. Or start it
with the new KEK in `HEARTH_KEK` and the old KEK in `HEARTH_PREVIOUS_KEK`, to rotate at once.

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

If a realm is archived while it still has users and no `migrate_from` destination was configured, Hearth:

1. Emits a structured `WARN` log entry at startup identifying the realm and user count.
2. Continues startup normally — orphaned realms are **never** a startup blocker.
3. Displays a recovery banner in the Admin UI on the realm's detail page.

From the Admin UI an operator can:
- Configure a `migrate_from` on another realm and restart to migrate the data.
- Click "Delete permanently" to hard-delete the orphaned realm and all its data.

---

## Full Example

```yaml
realms:
  # Destination realm — absorbs users from "legacy" on next boot.
  customer-portal:
    display_name: "Customer Portal"
    migrate_from: legacy           # move semantics; "legacy" archived after success
    migrate:
      orgs: true
      on_conflict: skip            # skip conflicting emails, keep going
    rotate_signing_key: true       # also rotate JWT signing key this boot

  # Source realm — will be archived automatically after migration.
  # Remove archive_drop or set to false to preserve data after archiving.
  legacy:
    display_name: "Legacy (migrating out)"
    archive_drop: false

  # A realm that is copied to "staging" without being archived.
  production:
    display_name: "Production"

  staging:
    display_name: "Staging"
    copy_from: production          # copy semantics; "production" stays Active
    migrate:
      orgs: false
      on_conflict: skip
```

---

## Config Snapshot and Diff Engine

After each successful startup Hearth writes a secrets-stripped snapshot of the active configuration to the WAL under the key `config:snapshot:latest`. Secrets (passwords, API keys, client secrets) are stripped before writing — the snapshot is safe to inspect.

On the next boot the diff engine compares the new config against the snapshot and emits a `ConfigDiff` variant for every detected change. Each variant is handled by a dedicated migration handler:

| Change detected | Handler |
|-----------------|---------|
| Realm slug added | Restore archived realm or create new |
| Realm slug removed | Archive realm (soft-delete) |
| `migrate_from` declared | Run cross-realm user migration |
| `copy_from` declared | Run cross-realm copy |
| `rotate_signing_key: true` | Generate new Ed25519 key (and a new RS256 ID-token key, if the realm has one), enter grace period, write an audit event |
| `password_memory_cost` changed | Mark realm for lazy rehash |
| `archive_drop: true` set | Hard-delete instead of archive on slug removal |

The `ConfigDiff` enum is exhaustive — the Rust compiler enforces that every variant has a handler, preventing silent no-ops when new migration types are added.
