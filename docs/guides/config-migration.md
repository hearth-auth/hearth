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

To delete an archived realm's data for good, run the command where it reaches the server, or click "Delete permanently" in the Admin UI:

```bash
export HEARTH_ADMIN_TOKEN=$(hearth admin token --user ops@example.com)
hearth realm delete legacy --url https://auth.example.com --token-env HEARTH_ADMIN_TOKEN
```

The command refuses a realm that is still in use. Only a backup brings the data back.

---

## Cross-Realm User Migration

Declare `migrate_from` on the **destination** realm (the one that should receive users). Hearth runs the migration on the next boot automatically.

```yaml
realms:
  new-portal:                    # destination
    migrate_from: legacy-portal  # source slug
    migrate:
      users: true                # default: true
      orgs: true                 # default: true
      applications: true         # default: true — OAuth clients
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
      users: true
      orgs: false
      on_conflict: skip
```

### Conflict resolution

| `on_conflict` | Behaviour |
|---------------|-----------|
| `error` (default) | Startup aborts if a user with the same email already exists in the destination. Operator must resolve manually. |
| `skip` | Conflicting users are left in the source; migration continues with the remaining records. |

### Atomicity and crash safety

Each user is written to the WAL as an atomic batch. A progress key (`config:migration:progress:{source}:{user_id}`) is committed after each user. If Hearth crashes mid-migration, the next boot resumes from the last completed user — no user is migrated twice, no user is lost.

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
      users: true
      orgs: true
      applications: false          # do not copy OAuth clients
      on_conflict: skip            # skip conflicting emails, keep going

  # Source realm — will be archived automatically after migration.
  legacy:
    display_name: "Legacy (migrating out)"

  # A realm that is copied to "staging" without being archived.
  production:
    display_name: "Production"

  staging:
    display_name: "Staging"
    copy_from: production          # copy semantics; "production" stays Active
    migrate:
      users: true
      orgs: false
      applications: true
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
| `password_memory_cost` changed | Mark realm for lazy rehash |

The `ConfigDiff` enum is exhaustive — the Rust compiler enforces that every variant has a handler, preventing silent no-ops when new migration types are added.
