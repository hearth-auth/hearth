# Backup and Restore Guide

Hearth ships a built-in backup CLI that exports realm data to a self-contained `.hearth-backup` archive and restores from it without a running server. The backup engine reads directly from the embedded storage engine, so no HTTP server needs to be running during the operation.

> **The server must in fact be stopped, not merely unnecessary.** The data
> directory carries an exclusive `LOCK`. Run any `--data-dir` subcommand against
> a live instance and it exits `2` with
> `data directory '…' is already locked by another process`.

> **Exporting a KEK-encrypted store.** Production requires a key-encryption key,
> and every CLI subcommand that opens the data directory needs it too — otherwise
> the export hits an `HKEY` envelope it cannot open. Supply it either way:
>
> ```bash
> # Either: the environment variable (takes precedence)
> export HEARTH_KEK=$(cat /etc/hearth/kek.hex)
> hearth backup create --data-dir /var/lib/hearth/data
>
> # Or: point the command at the config file that carries it
> hearth backup create --data-dir /var/lib/hearth/data --config /etc/hearth/hearth.yaml
> ```
>
> `--config` reads only `security.key_encryption_key`; it does **not** run the
> full production validator, so a config that has drifted elsewhere still lets
> you take a backup. `HEARTH_MASTER_KEY` must also be set, as it is for `serve`, and
> `HEARTH_BACKUP_PASSPHRASE` (see [Backup passphrase](#backup-passphrase)).
>
> Until task 26.21 this was impossible by any route: the command read neither the
> environment variable nor a config file, and there was no `--config` flag, while
> the error it printed named both.

> **A mistyped `--data-dir` now fails.** `backup create` READS a store, so it no
> longer creates a missing directory: a path that does not exist is refused, and
> so is a directory that holds no realms. `backup verify` refuses an archive with
> zero files for the same reason. Until task 26.26 all three reported success —
> a typo produced an empty archive, `create` exited `0` after printing only
> `warning: no realms found to export`, and `verify` answered
> `OK — all checksums match (0 files verified)` and exited `0` as well.
---

## Archive format

A `.hearth-backup` file is a zstd-compressed archive. Inside, each realm is stored under `realms/<slug>/` with one NDJSON file per entity type. When two realm names give the same slug, the later realm's folder is `realms/<slug>-<realm id>/`:

| File | Contents |
|---|---|
| `manifest.json` | Archive header: version, timestamp, record counts, SHA-256 checksums, optional DEK |
| `realms/<slug>/realm.json` | Realm configuration record |
| `realms/<slug>/users.ndjson` | User records (one JSON object per line), each with its password hash in the field `credential` when the user has a password |
| `realms/<slug>/mfa_factors.ndjson` | TOTP secrets, recovery codes and WebAuthn passkeys |
| `realms/<slug>/clients.ndjson` | OAuth 2.0 application registrations, including each client's credentials (see [Client credentials](#client-credentials)) |
| `realms/<slug>/roles.ndjson` | RBAC role definitions |
| `realms/<slug>/permissions.ndjson` | Permission definitions |
| `realms/<slug>/groups.ndjson` | Group definitions |
| `realms/<slug>/group_memberships.ndjson` | Group-to-member edges (users and nested groups) |
| `realms/<slug>/assignments.ndjson` | Role/group assignment records |
| `realms/<slug>/scopes.ndjson` | OAuth 2.0 scope definitions |
| `realms/<slug>/organizations.ndjson` | Organization records |
| `realms/<slug>/organization_memberships.ndjson` | Organization membership records, with each member's role |
| `realms/<slug>/user_permissions.ndjson` | Permissions granted directly to a user, for the realm or for one organization |
| `realms/<slug>/organization_roles.ndjson` | Additional roles of organization members |
| `realms/<slug>/consents.ndjson` | OAuth consent records |
| `realms/<slug>/agents.ndjson` | Agent records. An agent's login is a client record in `clients.ndjson`; the API keys of an older archive are not restored |
| `realms/<slug>/identity_providers.ndjson` | External IdP connector configurations, under their original `IdpId` |
| `realms/<slug>/federation_links.ndjson` | User-to-IdP account links (both index directions rebuilt on import) |
| `realms/<slug>/webhook_subscriptions.ndjson` | Webhook subscriptions (made under `/admin/webhooks` or in the admin console), HMAC signing secret included |
| `realms/<slug>/webhooks.ndjson` | **Older archives only.** Webhooks from a store that the dispatcher never read, so they never delivered. A restore skips them, counts them as `webhooks` in the restore summary, and logs a warning; it never fails the restore. Archives from those releases also do not carry the subscriptions that did deliver: create them again after the restore |
| `realms/<slug>/saml_service_providers.ndjson` | **Retired in 3.0.0.** Written by earlier releases for the SAML IdP side. Hearth refuses an archive with this member and names it |
| `realms/<slug>/saml_signing_key.json` | The realm's SAML RSA key and certificate (AES-256-GCM encrypted with the DEK; re-sealed under the destination's KEK on import) |
| `realms/<slug>/scim_mappings.ndjson` | SCIM `externalId` mappings for users and groups |
| `realms/<slug>/invitations.ndjson` | Organization invitations, with the token, dedup and listing indexes rebuilt on import |
| `realms/<slug>/revocations.ndjson` | Token revocations: revoked access-token JTIs (with their expiry), blocked DPoP key thumbprints and revoked AAT JTIs. Re-applied to the restored node's blocklists, so a sessionless (`client_credentials` or agent) token revoked before the backup stays revoked. Expired JTIs are omitted. Also each user's required-action generation, so a required-action link ended by a session revocation before the backup stays ended (a restore only ever raises a generation), and the single-use markers of required-action flows (and forced password updates) that had already ended, so none can end a second time. Also the [trust policies](./api-reference.md#trust-policies) that limit what the operators may do in the realm; a restore adds no permission for the operators to a realm that has a policy |
| `realms/<slug>/retiring_signing_keys.json` | Signing keys still inside a rotation grace window (AES-256-GCM encrypted with the DEK; re-sealed under the destination's KEK on import) |
| `realms/<slug>/signing_key.json` | Realm signing key (AES-256-GCM encrypted with the DEK) |
| `realms/<slug>/audit.ndjson` | Audit events (**only when `--include-audit` is passed**) |
| `realms/<slug>/audit_chain.json` | The audit chain key and anchor for those events (AES-256-GCM encrypted with the DEK) |

The NDJSON format has one JSON object on each line. The backup writes the
records one at a time, and the members in the order a restore imports them.

**How a restore reads the archive.** A restore reads the archive as a stream,
twice (#867). The first pass decrypts and checks every member: it refuses a
member that does not decrypt, a malformed record line, a user line with the
password hash of another user, a member it does not know, a member that is in
the archive twice and an audit chain that does not match its own hashes. It
writes nothing. The second pass imports the records, one at a time. So a
damaged or changed archive stops the restore before anything is written,
wherever the damage is in the archive. All realms of the archive are checked,
and compared with the target, before the first one is written. `hearth backup
restore` does this before it creates the data directory. The settings of a
realm that the restore creates must be ones that the admin API accepts. One record can be at
most 16 MiB and the manifest at most 16 MiB. A restore holds one decrypted chunk of
64 KiB, one record and one chunk of 512 audit events at a time; its extra
memory is a few MiB, whatever the number of users in the archive and whatever
the realm in the target already holds. The report lists at most 1,000 conflicts
of one kind (for example, users that are already there) and counts the rest. The
list of users and rights that come back into a live realm is always complete.

**Member encryption.** Every member is encrypted with the archive DEK in
chunks of 64 KiB (AES-256-GCM, the STREAM construction). Each chunk has its
own authentication tag. The nonce of each chunk holds the chunk number and a
flag for the last chunk, and the member path is authenticated data. A restore
therefore refuses a member with a changed, reordered, removed or added chunk,
a member that is cut short, and a member that was moved to another path.
Archives from Hearth versions before this format (archive format version 3 or
lower) are refused with `unsupported archive format version`.

### What a backup does not carry

**Read this before you treat a restore as a complete recovery.** The list above
is the *whole* archive. Exactly one entity family is not in it, and it is left
out on purpose. Every family that was missing by accident now round-trips
(OpenSpec 26.40). `hearth backup create` and `hearth backup restore` both print
the remaining row at the end of a run so it cannot be missed.

| Not carried | What a restore loses |
|---|---|
| **Sessions** | Every session — and so every session-bound access and refresh token and every SSO cookie — issued before the backup is dead after the restore, even though the signing key survives. **This one is deliberate and stays that way.** A session is per-node live state carrying a session version and a device binding, and a revocation recorded *after* the backup is not in the archive — so restoring sessions would resurrect exactly the sessions an operator revoked. Treat a restore as a re-authentication event for users. **It is not one for sessionless tokens:** a `client_credentials` or agent access token carries no session, verifies against the restored signing key, and stays valid until its `exp` (at most the configured access-token TTL). Revocations recorded *before* the backup travel in `revocations.ndjson` and are re-applied; a revocation recorded *after* the backup is not in an older archive, so re-revoke those tokens (or rotate the realm signing key) after restoring one. |

An account that an administrator set back to waiting for the verification of its address counts
after a restore as one that was never verified. When its owner confirms the address, Hearth removes
the password and the second factors that were set before, and the owner sets new ones.

**Archives written by Hearth 4.18.6 or earlier** also lack two things:

- **Direct user permissions and additional roles of organization members.** The
  restore warns about it. Compare the permissions of the users with the original
  realm and grant what is missing, or take a new backup while the original server
  still runs.
- **The pepper version of each password** (`security.password.pepper`). Hearth
  then treats every password as hashed without a pepper. A user whose password
  was hashed with one cannot sign in with it and must reset it. When the target
  has a pepper configured, the restore warns and says how many users have a
  password. Give `hearth backup restore` the server's `--config`: without it the
  command cannot see the pepper.

**A pepper is configuration, not data.** The archive names the pepper version of
each password, never the key. The target needs the same `security.password.pepper`
as the original server, or users with peppered passwords cannot sign in. When
its version is missing from the target's configuration, the restore warns and says
how many users that concerns. That is a warning only: the exit code stays `0` and
the realm opens, because the passwords work again as soon as you add the pepper.

**An additional role of an organization member comes back only with its own role.**
If the name now belongs to another role in the target realm, the restore skips the
member's role and lists it in the report.

Two things about the closed families are worth knowing before you rely on them.

**Secret material is re-sealed, not copied.** Key material at rest is sealed
under the node's KEK. The SAML signing key and any retiring signing keys are
therefore *unsealed* into the archive member (which is itself encrypted with the
archive DEK) and re-sealed under the **destination's** KEK on import. A restore
that copied the sealed bytes verbatim would write ciphertext the destination
cannot open, and the failure would not surface until the first SAML login or the
first validation of a pre-rotation token. An agent's login needs none of this:
its client secret is stored as a hash, so the restored hash verifies the same
secret.

**Retiring signing keys resume their grace window, they do not restart it.**
The deadline carried in the archive is an absolute instant. A key whose grace
window has already closed by the time you restore is skipped, because the origin
would no longer accept it either; the restore report counts it under
`retiring keys … skipped`.

**A key a realm rotated away from never comes back.** Every signing-key
rotation — of any realm, the system realm included, and of both the Ed25519
key and the RS256 ID-token key — records every key it retires and every
retiring key it purges (a revoking rotation, `grace_period_secs=0`, purges them
all), in the same atomic write as the rotation itself. A restore that replaces
a live key records the key it displaces the same way. A restore refuses an
archived retiring key that record names once the target no longer holds it
(reported as an error on that key, in `skip` and `merge` alike), and refuses a
realm restored as new — absent from the target, or deleted since the archive
was made — whose archived active key the record names, before writing
anything. The record carries no key material and outlives the realm, so an
archive made before you rotated a compromised key cannot put that key back into
this data directory, even after the realm is deleted; restore a backup made
after the rotation. A restore into a fresh, empty data directory has nothing to
compare against, so restore the newest archive there.

**Archives taken before these members existed do not contain them.** An older
archive restores exactly as it did before: the members are simply absent, and
absent means "there were none of these".

Empty sections are omitted from the archive, so an absent member means "there
were none of these" — which is also why a *deleted* member used to be
indistinguishable from an empty one. See
[`hearth backup verify`](#hearth-backup-verify).

### The system realm is included

An unfiltered `hearth backup create` exports the **system realm** (the nil-UUID
realm that holds every operator-console account) alongside the realms
`GET /admin/realms` lists. It did not until task 26.39: the unfiltered export
enumerated realms through `list_realms`, which deliberately hides the system
realm, so a "full" backup contained no administrative identity at all. An
instance restored from its own full backup answered `401` at `/ui` while the
origin answered `200` — and neither `create`, `restore` nor `inspect` mentioned
the omission.

That does mean operator credentials (Argon2id hashes) and the system realm's
signing key are in the file. They are protected exactly as every other realm's
already were: `backup create` refuses to write an archive at all without
`HEARTH_BACKUP_PASSPHRASE` or `--encrypt`, and every section is AES-256-GCM encrypted
under a DEK wrapped with Argon2id from that passphrase. Treat the archive and
the passphrase as you would the data directory itself. If you want an archive
without it, name a single realm with `--realm <name>`.

**Which archives contain it:**

| Export | System realm included? |
|---|---|
| `hearth backup create` (no `--realm`) | **Yes** |
| `hearth backup create --realm <tenant>` | No |
| `hearth backup create --realm 00000000-0000-0000-0000-000000000000` | Yes, alone |
| `POST /admin/backup` by a **system-realm** caller (nil `X-Realm-ID`, `hearth.admin` + `hearth.export`) | **Yes** — appended to a full export; `?realm=system` exports it alone |
| `POST /admin/backup` by a tenant-scoped caller | **Never** — its own realm only; `?realm=system` is `403` |
| `POST /admin/backup` from **v1.6.11 or earlier** | **No** — no HTTP export carried it before this release |

`hearth backup inspect` lists the realms an archive carries; the system realm is
the entry whose `realm_id` is `realm_00000000-0000-0000-0000-000000000000` (slug
`system`).

### Restoring the system realm

`hearth backup restore` restores the system realm's contents — operator accounts
with their password hashes and second factors, the system realm's roles, groups
and role assignments (the `realm.admin` grant the console checks), its signing
key and any retiring keys, and its audit log when the archive has one — into the
target's system realm. Before this release it refused the system realm
(`operation not permitted on the system realm: import_realm`) and aborted the
whole restore.

It follows the same rules as every other realm, with one difference that comes
from the system realm always existing (engine construction seeds it, with a
fresh signing key and no users, in every data directory):

| Mode | Operator accounts and other records | System signing key |
|---|---|---|
| `skip` (default) / `merge` | Missing records are added; existing ones are kept (reported as conflicts) | Installed when the target's system realm **holds no user** — a fresh data directory, whose seeded key has signed nothing. Kept (reported as a conflict) when the target already has operators |
| `overwrite` | Existing records are replaced by the archived ones | As `skip` — a live key is **kept** — unless you also pass `--replace-system-signing-key` (CLI only): then the live key is **replaced**, and every token it signed stops verifying at once |
| `--dry-run` | Compared with the target, nothing written | Reports what the real run would do — installed, kept, replaced or refused — and writes nothing |

**A retired system key is never reinstalled.** Every rotation of the system
realm's signing key records the key it retires (and every retiring key it
purges), and so does a `--replace-system-signing-key` restore for the key it
displaces. A restore refuses an archived system key that record names — or
that is still one of the target's retiring keys — in every mode and even with
`--replace-system-signing-key`, and refuses to reinstate an archived retiring
key a revoking rotation purged. An archive made before you rotated a
compromised key therefore cannot bring that key back into a live instance;
restore a backup made after the rotation. The record lives in the data
directory: a restore into a fresh, empty directory has nothing to compare
against, so restore the newest archive there. `POST /admin/backup/restore`
never replaces a live system key — the caller's own token is signed with it.

A system-realm archive never writes, into the system realm, what the live API
cannot create there: organizations (and their memberships and invitations),
agents, external identity providers, federation links, SAML service providers,
OAuth consents (they name a client, and the system realm has none), SCIM
`externalId` mappings, and a SAML or RS256 ID-token signing key. Such a record is refused and reported,
and the rest of the restore carries on.

The system realm's record itself is not re-created; its contents are imported
into the system realm that already exists. In the restore report the `realms`
row of the `system` realm is the signing key's outcome.

The fail-closed signing-key rule applies unchanged: an archive whose system realm
carries no signing key is refused unless you pass `--allow-missing-signing-key`,
in which case the accounts are restored and the target keeps the key it has.

**Who may restore it.** The CLI (an operator with the data directory) and, over
HTTP, a **system-realm caller holding `hearth.admin`** (plus `hearth.export`).
A system-realm caller's backup export or restore reaches every realm — operator
accounts and the system signing key included — so a system-realm operator
delegated only a sub-admin permission (`hearth.users.admin`,
`hearth.realm.admin`, …) is refused (`403`) even with `hearth.export`.

**Every HTTP restore needs `hearth.admin`.** A restore writes users and their
credentials, clients, roles and role assignments, agents and retiring signing
keys at once — every sub-admin domain — so `POST /admin/backup/restore`
requires `hearth.admin` (which the seeded `realm.admin` role carries) plus
`hearth.export`, for a tenant-scoped caller too. A tenant sub-admin
(`hearth.users.admin`, `hearth.realm.admin`, `hearth.clients.admin`,
`hearth.agents.admin`) holding `hearth.export` may still **export** its own
realm (assign the seeded `hearth.export` role next to the sub-admin role; a
custom role cannot hold a `hearth.*` permission), but its restore is refused (`403`) before anything is read, written or
counted against the hourly quota. A tenant-scoped caller's `POST /admin/backup/restore` is authorized against
**every** realm in the archive before its first write: an archive carrying the
system realm, or any other realm but its own, is refused with `403`, in every
mode, and nothing — not even the restore's own audit event — is written.

**After the restore** operators sign in at `/ui/admin/login` with their original
passwords and second factors. Sessions are not restored (see
[What a backup does not carry](#what-a-backup-does-not-carry)), so everyone signs
in again. `hearth backup restore` ends by saying what actually happened: how many
operator accounts it restored, kept (already present) or refused, and what it did
with the system signing key. When it restored no operator from the archive it
says that operator-console access did **not** come back.

### Audit chain verification

Restore re-signs every imported audit event under the **destination** realm's
HMAC key, because the source realm's key is not the destination's. That means
the hashes the archive carries are replaced, so restore checks them first:
`audit_chain.json` holds the source realm's chain key and anchor, and the
restore walks the exported events against them in its first pass, before it
writes anything. A chain that does not match its own hashes aborts the restore,
and the message names the realm and each break: the number of the event in the
export and its ID.

A break is not always tampering. Hearth 4.18 and earlier could split the chain
of a realm itself ([Audit chain check](./upgrading.md#audit-chain-check-after-the-move-to-one-audit-engine)).
Hearth cannot tell the two apart. `backup create --include-audit` and
`backup verify` report a broken chain at once, with the places. They still exit
with `0`. `backup verify` needs `HEARTH_BACKUP_PASSPHRASE` for this check, because
the events are encrypted; without it, it says that the chains were not checked.

To restore such an archive, run `hearth backup restore` with
`--accept-broken-audit-chain`. The events are restored as they are, the restore
prints each break, and the audit log of the realm gets a `backup_restored` event
with `"outcome": "broken_audit_chain_accepted"`, the number of breaks and the
first 100 places. After the restore the check of the live log answers
`"ok": true`: the events have new hashes, so only that event still tells you
that the source was broken. `POST /admin/backup/restore` has no such option.

The manifest records whether the chain material was written
(`audit_chain_included`). Because the manifest is checksum-covered — and its
signature is verified on every production restore (see
[Signed archives](#signed-archives)) — deleting `audit_chain.json` to reach the
unverified path fails the restore rather than skipping the check.

Archives written before this member existed carry audit events with no chain
material. Those still restore, with a warning: their restored chain attests to
the restore, not to the source. Re-export to get a verifiable audit section.

**Where restored events land.** Imported events are appended at the **end** of
the destination realm's chain, never slotted in among — or re-signed together
with — events the realm already holds, so the realm keeps verifying (`POST
/admin/audit/verify`) after a restore into a live instance. Every
imported event carries a `backup_restore` entry in its metadata with its
`original_timestamp`, so restored history is never mistaken for events this
instance recorded. Into a realm with no audit event yet (a fresh data directory)
events keep their original timestamps; into a realm that already has events
each is stamped with the restore time, the original kept in the marker. An event
the realm already holds (same id) is skipped, so restoring the same archive
twice adds nothing. One exception: an event that 6.0.0 or an older version
moved between two realms that both held events, and that now returns to the
first one, is stored a second time. The `BackupRestored` event of `POST /admin/backup/restore`
is recorded after the import, in the caller's realm.

**A restore does not stall live audit writes.** Events are imported in atomic
chunks of 512. The realm's audit chain is locked for one chunk's hashing and
write at a time — never across its fsync, nor across the whole import — so
audit writes to the same realm made while a large archive is restoring wait at
most for one chunk, and the chain keeps verifying with them interleaved: once a
live event lands between two chunks, the rest of the import is stamped after it.
A chunk that fails leaves the chunks before it written and verifiable.
In a cluster, wait until a restore is on every node before you restore the same
archive again: a node that is behind does not see the events of the first restore
and adds them a second time. A chunk of more than 4 MiB, such as 512 events with
16 KiB of metadata each, is refused in a cluster with an error that names the limit.

### Backup passphrase

Every archive is encrypted. Its data key is wrapped with the **backup passphrase**,
which comes from the `HEARTH_BACKUP_PASSPHRASE` environment variable (or, for the
CLI only, from a prompt: `backup create --encrypt`, or `backup restore` when the
variable is not set). `POST /admin/backup` and `POST /admin/backup/restore` read
the variable from the server's environment and answer `503` without it.

The backup passphrase is **not** `HEARTH_MASTER_KEY`. Keep them apart:

- A rotated or lost master key does not lose the backups. Store the passphrase
  away from the hosts, so that a restore after the loss of a host still works.
- A leaked passphrase opens the archives, but not a data directory.

Archives written before this change (Hearth 4.10 and earlier) used the value of
`HEARTH_MASTER_KEY` as the passphrase. To restore one, set
`HEARTH_BACKUP_PASSPHRASE` to that old master key value for the restore.

### Signed archives

Encryption and checksums do not prove **who** produced an archive: the
checksums live in the very `manifest.json` an attacker would rewrite, and the
encryption passphrase is shared by every operator who can run a restore. The
only proof of origin is a detached **Ed25519 signature** over the manifest
(`detached_signature_b64`). Because the manifest carries the SHA-256 of every
member, signing it signs the whole archive.

**Restore is fail-closed.** Outside dev mode an archive is restored only when
its signature verifies against the configured verify key:

| Verify key (`security.backup.verify_key` / `--verify-key`) | Archive | CLI `backup restore` | HTTP `POST /admin/backup/restore` |
|---|---|---|---|
| configured | signed with the matching key | restores | restores |
| configured | unsigned, or signed with another key, or edited after signing | **refused** — `--allow-unsigned` does not override a configured key | **refused** (also in dev mode) |
| not configured | any | **refused** unless `--allow-unsigned` is passed | **refused** outside dev mode — no override; `--dev` servers restore with a warning |

The private key never needs to be on a server that restores. Keep it on the
host that takes backups; give restoring instances only the public key.

**One-time setup:**

```bash
# 1. Generate a key pair. Writes the private key (PEM, mode 0600) and prints
#    the public verify_key.
hearth backup keygen --output /etc/hearth/backup-signing.pem
# → verify_key: <43-character base64url public key>

# 2. Configure the public key on every instance that restores (hearth.yaml):
#      security:
#        backup:
#          verify_key: "${HEARTH_BACKUP_VERIFY_KEY}"
```

A key from `openssl genpkey -algorithm ed25519 -out backup-signing.pem` works
too; derive its `verify_key` with
`openssl pkey -in backup-signing.pem -pubout -outform DER | tail -c 32 | basenc --base64url | tr -d '='`.

**Signing:** pass `--sign-key` to `hearth backup create`, or sign an existing
archive — including every archive downloaded from `POST /admin/backup`, which
the server cannot sign because it holds no private key — with
[`hearth backup sign`](#hearth-backup-sign).

**Restoring without a key.** Archives created before this release are
unsigned. Verify one (`hearth backup verify`), then either sign it with
`hearth backup sign` or restore it with `hearth backup restore --allow-unsigned`
— either way, only for an archive whose origin you have established out of
band. `verify` passing does not establish it (see
[`hearth backup sign`](#hearth-backup-sign)).

### Signing key encryption

Every backup includes an AES-256-GCM encrypted copy of each realm's Ed25519 signing key, protected by a random 32-byte **DEK** (Data Encryption Key). The DEK itself is stored in `manifest.json`, encrypted with the backup passphrase.

A realm in which any client selected RS256 ID tokens (`id_token_signed_response_alg: RS256`) also has an RSA ID-token signing key. It travels the same way — `id_token_signing_key.json`, plus `retiring_id_token_signing_keys.json` for keys still inside a rotation grace window — and is re-sealed under the destination's KEK on restore, so ID tokens issued before the backup keep verifying against the restored JWKS. An archive whose clients receive RS256 ID tokens but which carries no restorable RSA key fails closed exactly like a missing Ed25519 key, with the same `--allow-missing-signing-key` override.

### Client credentials

Each client record carries everything the client authenticates with: the
stored client-secret **hash** (never a plaintext secret), the assertion public
key, the inline `jwks` / `jwks_uri`, and its `dpop_bound_access_tokens` and
`require_pkce` flags,
together with its consent, logout, CORS, MFA and lifecycle settings. A restore writes them back in the same single write that re-creates
the client, so a confidential or `private_key_jwt` client comes back exactly
as strong as it was: it authenticates with the same secret or key, and is
still refused without it. The secret hash is restored verbatim — only the two
formats Hearth writes (`$argon2id$…` and `$hearth-sha256$v=1$…`) are accepted,
and an `$argon2id$` hash whose cost is above the ceilings password
verification enforces (`m` 1 GiB, `t` 64, `p` 16) is refused: the stored hash
chooses the work every authentication attempt costs, so an archive must not
be able to choose a four-terabyte allocation. Client-secret verification
refuses such a hash too (the secret does not match, and the KDF never runs).

A restore never re-creates a client weaker than its source. A client whose
record does not restore — a secret hash in an unknown format or above the
cost ceilings, a JWKS or
assertion key that no longer validates — is **not restored** and is listed, with the reason, in the
restore report (`errors` in the HTTP response, `conflicts` in the CLI output),
and counted as `errored`. So is a record that carries no credential at all
although its grants (`client_credentials`, `jwt-bearer`) are only ever issued
to a client that authenticates: that is what an archive that lost the
credential looks like, and restoring it would create a public client in place
of a confidential one. Every archive written by a 1.x server carries the full
record; this guards hand-built or edited archives. Register such a client
again, or restore from an archive that carries its credential.

The record is validated before anything is written or deleted, with exactly
the rules the restore applies. In `--mode overwrite` a refused record
therefore never costs the live client: the live client is kept unchanged (it
still authenticates as before) and the refusal is reported. A `--dry-run`
runs the same validation and reports the clients the real restore would
refuse, instead of counting them as created.

Before this release a restore dropped these fields and re-created **every**
client as a public client. If you restored an archive with an earlier 1.x
build, restore it again with this build (or re-register the affected
clients).

The DEK is wrapped with the backup passphrase (`HEARTH_BACKUP_PASSPHRASE`, or the one that `--encrypt` asks for) using **Argon2id** (m=65536, t=3, p=4) so that the archive is self-contained and the passphrase is the only external secret needed to restore signing keys. KDF parameters (algorithm, memory, iterations, parallelism, salt) are stored alongside the wrapped DEK in `manifest.json`.

#### What an unencrypted archive does *not* contain

The `signing_key.json` member is only restorable when the archive is encrypted and you have its passphrase. An **unencrypted** archive (only old releases wrote one), or one opened without the passphrase, carries **no usable signing key**: the realm records, users, credentials, clients, RBAC model, organizations, and (optionally) audit events are all present, but the Ed25519 signing key is not.

Restoring such an archive would generate a **fresh** signing key, which invalidates every JWT and session issued before the backup. Because that is a silent, data-loss-adjacent outcome, **restore fails closed** on a missing signing key (see [`hearth backup restore`](#hearth-backup-restore) below): it aborts with an actionable error rather than degrading. `hearth backup create` always writes an encrypted archive: it refuses to run without `HEARTH_BACKUP_PASSPHRASE` or `--encrypt`.

---

## Commands

### `hearth backup create`

Exports all realms (or a specific realm) to a `.hearth-backup` archive.

```
hearth backup create [OPTIONS]
```

| Flag | Default | Description |
|---|---|---|
| `--output`, `-o` | `./hearth-backup-<timestamp>.hearth-backup` | Output archive path. The archive is written to `<output>.partial` and takes its name only when it is complete, so a failed backup leaves the older file of that name as it was |
| `--realm` | all realms | Export only this realm (name or UUID) |
| `--include-audit` | off | Include audit events in the export (can be very large) |
| `--encrypt` | off | Protect the signing-key DEK with an interactively-prompted passphrase |
| `--sign-key` | none | Sign the manifest with this Ed25519 private key (PEM) so a production restore can authenticate it. Without it the archive is unsigned — see [Signed archives](#signed-archives) |
| `--data-dir` | `data` | Path to the Hearth data directory |
| `--config`, `-c` | none | Path to `hearth.yaml`, read for `security.key_encryption_key`. Needed for a KEK-encrypted store unless `HEARTH_KEK` is exported |

**Examples:**

```bash
# Full backup, all realms
hearth backup create --data-dir /var/lib/hearth/data

# Single realm, custom output path
hearth backup create \
  --data-dir /var/lib/hearth/data \
  --realm production \
  --output /backups/prod-$(date +%F).hearth-backup

# Encrypted, signed backup including audit log
hearth backup create \
  --data-dir /var/lib/hearth/data \
  --include-audit \
  --encrypt \
  --sign-key /etc/hearth/backup-signing.pem \
  --output /backups/full-encrypted-$(date +%F).hearth-backup
# → prompts: "Enter backup passphrase:"
```

**Exit codes:** `0` success · `1` partial failure · `2` fatal error.

---

### `hearth backup restore`

Restores realm data from a `.hearth-backup` archive into an existing data directory.

```
hearth backup restore --input <archive> [OPTIONS]
```

| Flag | Default | Description |
|---|---|---|
| `--input`, `-i` | required | Path to the archive |
| `--realm` | all realms | Restore only this realm (by archive slug) |
| `--mode` | `skip` | Conflict resolution: `skip` keeps existing records. `overwrite` is **refused** when the target realm is already present, also when this same archive restored it, unless a restore of it did not finish — see below |
| `--dry-run` | off | Check the archive, compare it with the data directory and report what the restore would create, skip and refuse, without writing. Audit events are counted, not compared: the real run skips those the realm already holds. A record that the store refuses only when it is written is not foreseen. A data directory without a store is not created. Opening an older store can still upgrade its format |
| `--skip-verify` | off | Skip the integrity check restore runs before it writes. Only for a very large archive already verified out of band. **Refused whenever a verify key is configured** — usable only together with `--allow-unsigned` (see below) |
| `--accept-broken-audit-chain` | off | Restore the audit events even though their hash chain is broken in the archive, and record each break in the audit log ([Audit chain verification](#audit-chain-verification)) |
| `--allow-missing-signing-key` | off | Restore anyway when the archive has no restorable signing key, accepting a freshly generated key (see below) |
| `--replace-system-signing-key` | off | With `--mode overwrite` only: also replace a **live** system realm's signing key with the archived one, signing every operator out. Never reinstalls a key the target rotated away from. See [Restoring the system realm](#restoring-the-system-realm) |
| `--verify-key` | from `--config` | Base64url Ed25519 public key the archive's manifest must be signed with. Overrides `security.backup.verify_key` |
| `--allow-unsigned` | off | Restore even though **no** verify key is configured, so the archive's origin is not authenticated. Never overrides a configured key. See [Signed archives](#signed-archives) |
| `--data-dir` | `data` | Path to the target data directory |
| `--config`, `-c` | none | Path to `hearth.yaml`, read for `security.backup.verify_key` and `security.key_encryption_key` |

Restore prints a table with one line for each kind of record (created, skipped, overwritten, errored), then the conflicts. Exit `0` means that no record failed; records that the realm already holds are skipped and do not change the exit code. Exit `1` means that some records were not restored; exit `2` means a fatal error (archive unreadable, target unopenable, or unrecognized archive member).

**Examples:**

```bash
# Dry-run to preview what would be restored
hearth backup restore \
  --input /backups/prod-2026-05-19.hearth-backup \
  --config /etc/hearth/hearth.yaml \
  --dry-run

# Full restore into an empty data directory; the verify key comes from the config
hearth backup restore \
  --input /backups/prod-2026-05-19.hearth-backup \
  --config /etc/hearth/hearth.yaml \
  --data-dir /var/lib/hearth/data-restored

# Restore a single realm, passing the verify key directly
hearth backup restore \
  --input /backups/prod-2026-05-19.hearth-backup \
  --verify-key "$HEARTH_BACKUP_VERIFY_KEY" \
  --realm production \
  --data-dir /var/lib/hearth/data-restored
```

> **Fail-closed on an unauthenticated archive (A-30).** Restore checks the
> manifest signature before it verifies checksums or writes anything. With no
> verify key configured it refuses and names the fix: configure
> `security.backup.verify_key` (or pass `--verify-key`), or pass
> `--allow-unsigned` for an archive whose origin you have verified out of band.
> A configured key is authoritative — an unsigned or badly signed archive is
> refused even with `--allow-unsigned`. Before this, the CLI restore never
> checked the signature at all, and the HTTP restore skipped it whenever no key
> was configured, which was the default.
>
> **A signed restore always verifies every member.** The signature covers
> `manifest.json` only; each member is bound to it by the SHA-256 the manifest
> records, and by nothing else — the importer does not re-hash what it imports.
> `--skip-verify` skips exactly those checksums, so combining it with a verify
> key would have logged "archive signature verified" over members anyone could
> have replaced after signing. Restore therefore **refuses** `--skip-verify`
> whenever a verify key is configured (exit `2`, before anything is written).
> The flag remains only for an `--allow-unsigned` restore, where nothing is
> being authenticated anyway.
>
> **What is imported is what was verified.** Restore reads the archive through
> a private, unlinked copy taken when it starts (the HTTP endpoint streams the
> upload into one), and every later pass — signature, checksums, import — reads
> that copy. It used to reopen `--input` for each pass, so anyone able to write
> that path could replace the archive after it had been verified and have the
> replacement imported. The copy lives in the system temporary directory
> (`$TMPDIR`) and needs as much free space there as the compressed archive.
> `hearth backup sign` works the same way, so it signs exactly the members it
> verified.

> **Signing-key continuity.** Restore preserves each realm's Ed25519 signing key by default (HEA-745). Every JWT issued before backup keeps validating after restore, and the realm's published JWKS `kid` is unchanged. If you need a fresh key after restore — for example because the original key is suspected compromised — rotate it explicitly with `POST /admin/realms/{id}/rotate-signing-key`. From the command line: `hearth realm rotate-signing-key <name> --grace-period 0s --url https://auth.example.com --token-env SYSTEM_TOKEN`. See the [Disaster Recovery Guide](./disaster-recovery.md#post-incident-signing-key-rotation) for the rotation procedure.
>
> **Fail-closed on a missing signing key (HEA-2168).** If the archive carries no restorable signing key (an unencrypted archive, one produced before signing-key export, or an encrypted archive opened without the passphrase), restore **refuses** with a clear error rather than silently minting a fresh key that would invalidate every pre-backup JWT and session. The remedy is to restore from an encrypted archive whose key round-trips and to give its passphrase in `HEARTH_BACKUP_PASSPHRASE`. If you genuinely intend to start the realm on a new key, pass `--allow-missing-signing-key` to acknowledge that every token issued before the backup will stop validating. The HTTP restore endpoint always fails closed and has no override.
>
> **Declared applications.** A restore does not replace an application that `hearth.yaml` declares,
> also with `--mode overwrite`: the next start applies the file again.
>
> **`--mode overwrite` will not replace a live realm (audit 2026-08-28 §3 B3).** Overwrite used to
> delete the target realm and then re-import it. `delete_realm` runs its cascade on a background
> task for a realm above `cascade_background_threshold` and returns before that cascade finishes, so
> the re-import raced its own deletion and usually lost: the realm was left destroyed, truncated, or
> without its signing key. Of 1,160 recorded runs none completed and 975 destroyed or truncated the
> realm. Restore now **refuses** when the target realm is already present, with nothing deleted.
> Restoring into a data directory where the realm is absent — the disaster-recovery case — is
> unaffected and needs no `--mode` flag at all. To genuinely replace a live realm, delete it
> explicitly, wait until `GET /admin/realms/{id}` answers `404`, then restore. A realm that is still
> being deleted is refused as a restore target. The same archive restored with `overwrite` a second
> time is refused too: what changed in the realm since the first restore is kept, so this is no way
> back to the state of the backup. Delete the realm and restore again for that. In an archive with
> several realms, a repeated `overwrite` still finishes the realms that are not complete. A realm whose restore did not finish is not a live
> realm: see "A restored realm stays suspended" below.
>
> **Fail-closed on unrecognized archive members (HEA-2160).** If the archive contains a member not recognized by the importer (for example, an archive produced by a newer or forked version of Hearth), restore aborts with exit `2` rather than silently skipping the unknown data. This prevents a partial restore from appearing successful while quietly discarding state. To recover, ensure the Hearth binary version matches or exceeds the version that produced the archive.

**Exit codes:** `0` success · `1` partial (some records were not restored) · `2` fatal error.

> **Names that are taken in a live realm.** A `skip` or `merge` restore into a live realm does not
> give a name to a second record. When a role, group or organization of the archive has the name or
> slug of another one in the realm, it is not restored, and neither are the assignments,
> memberships and invitations that belong to it. The report names each of them. Two roles that are
> the same (built-in roles, and roles with the same permissions, scope and status and no parent)
> count as one: assignments go to the role of the realm.
>
> **Old passwords and deleted accounts come back.** What a restore brings back is as it was when the
> archive was made. After a restore into an empty data directory, a password or client secret that
> was replaced since then is valid again, in place of the new one. Users, applications and agents
> that were deleted or disabled since then are active again. After a restore of an older archive,
> disable or delete these accounts again, and replace passwords and secrets that must not be valid.
>
> **Users and rights that come back.** A restore into a live realm can bring back a user or a right
> that was removed since the backup. The report lists each one: under "users and rights that the
> live realm did not have" in the command's output, and in `returned` in the HTTP answer. Read the
> list, and remove what must stay removed.
>
> **An interrupted restore into a new data directory.** `hearth backup restore` puts the file
> `.hearth-restore-unfinished` into a data directory that holds no realm, and deletes it when it has
> visited every realm. While the file is there, `hearth serve` refuses the directory, because realms
> can be missing. Run the same restore again, or delete the directory and restore into a new one. To
> start with the realms that are there, delete the file.
>
> **What the HTTP answer holds.** `POST /admin/backup/restore` answers with the counts of every kind
> of record for each realm (`counts`), how many records were refused (`records_not_restored`), the
> users and rights that came back (`returned`) and the reasons (`errors`). `200` alone does not mean
> that everything was restored: check `records_not_restored`. The audit event says `partial` then.
>
> **Free space.** `POST /admin/backup` and `POST /admin/backup/restore` keep the archive in a
> temporary file on the server. They stop before the volume of that file has less than 5 % free (at
> most 1 GiB), so a large archive cannot fill the disk of the store. A restore then answers `507`.
> Use the command line for a larger archive.
>
> A restore, over HTTP or from the command line, also looks at the volume of the data directory
> before it writes the first record. It needs twelve times the size of the unpacked records there,
> plus the same 5 %. It is that much because Hearth holds the old and the new files at once while it
> merges them; afterwards that space is free again. If there is less, the restore says how much it
> needs and changes nothing. In a cluster only the node that takes the request can look at its own
> volume: check the other nodes yourself.
>
> **Password costs.** A realm whose `password_memory_cost` or `password_time_cost` is below today's
> minimum gets the minimum, and the report says so. Stored passwords keep working. A cost above the
> limit is refused before anything is written.
>
> **Restore verifies the archive first (task 26.42).** Restore now runs the same
> SHA-256 integrity check as `hearth backup verify` *before* it creates the
> target data directory, and refuses an archive that fails it. Until this
> change it never verified at all: an archive `hearth backup verify` rejected
> with exit `3` — one checksum in the manifest set to 64 zeros — restored with
> exit `0` and `users — created: 3`. Corruption detection was opt-in and out of
> band while this guide presented `verify` as *the* integrity gate.
> `POST /admin/backup/restore` verifies too, and has **no** `--skip-verify`
> equivalent.
>
> **A restore is not transactional.** Verifying first puts flipped bytes, tampered checksums
> and missing members in front of the *first* write, so an integrity failure leaves the target
> untouched. A crash, a full disk or a refused record can still stop a restore halfway.
>
> **A restored realm stays suspended until its restore is complete.** Restore writes the realm as
> suspended and gives it the status from the archive as its last step, and only when every record
> was restored or skipped on purpose. Until then nobody can sign in to it: the sign-in pages answer
> `503`, and `hearth serve` logs a warning for it at start-up. The report names each record that was
> not restored, and the exit code is `1`. You have four ways on:
>
> - Restore **the same archive** again, in any mode. The restore continues and opens the realm when
>   nothing is missing. In an archive with several realms, a realm that is already complete is left
>   as it is.
> - Restore **another archive** with `--mode overwrite` (`mode=overwrite` over HTTP). This first
>   clears what the stopped restore wrote. Without `overwrite` another archive is refused, because
>   the realm would be a mix of two backups.
> - Unsuspend the realm, to open it without the missing records. This does not work for a realm that
>   was archived meanwhile: restore again, or delete it.
> - Delete the realm: take it out of `realms:` in `hearth.yaml`, reload or restart, then use
>   `hearth realm delete` or `DELETE /admin/realms/{id}`, as for every realm.
>
> While a restore works on a realm, the realm cannot be suspended, unsuspended or deleted: the
> server answers `409` with `HEARTH_REALM_RESTORE_RUNNING`.
>
> Only one restore can work on a realm at a time, over all nodes of a cluster. A second one is
> refused. When a node stops during a restore, another node can continue after two minutes; the same
> node can continue at once.
>
> This covers realms that the restore creates. A `skip` or `merge` restore into a live realm does
> not suspend it. In every realm, second factors are written before their users, and a user whose
> second factor could not be restored is not written at all; the report names that user.
>
> **Suspended and archived realms come back as they were.** A realm that was being deleted when the
> archive was made comes back archived. A realm that was archived after its restore stopped stays
> archived when you restore that archive again or overwrite the realm with another one: the next
> start or reload with the realm in `hearth.yaml` brings it back.

---

### `hearth backup verify`

Recomputes SHA-256 checksums of all files in the archive, compares them against `manifest.json`, and reconciles the manifest's file list against the archive's contents **in both directions**. Detects silent corruption, tampering, a member deleted from the archive, and a member added to it.

> **A deleted member used to be invisible (task 26.41).** Verification walked the
> entries *present* in the tar and checked the ones that also appeared in the
> manifest, so a file that was not there was never iterated and its absence was
> not an error. Deleting `users.ndjson` from an archive left `verify` printing
> `OK — all checksums match (15 files verified)` over fourteen files, and
> `restore` then exited `0` with `users — created: 0`: two commands in a row
> reporting success over a realm nobody can log in to. The manifest is now the
> authority on what the archive must contain, and the file count printed is the
> number of files actually read.

```
hearth backup verify --input <archive>
```

```bash
hearth backup verify --input /backups/prod-2026-05-19.hearth-backup
# → OK — all checksums match (13 files verified)
# → exits 0 (pass) or 3 (integrity failure)
```

**Exit codes:** `0` all checksums match · `3` one or more checksums do not match.

`verify` checks integrity, not origin: it does not check the manifest
signature. Restore does.

---

### `hearth backup sign`

Signs an existing archive's manifest with an Ed25519 private key, so a
production restore can authenticate it (see [Signed archives](#signed-archives)).
Use it for archives taken without `--sign-key`, including every archive from
`POST /admin/backup`.

`sign` verifies the archive's checksums first, but that proves only that the
archive is **internally consistent** — every member matches the checksum the
unsigned manifest records. It says nothing about where the archive came from:
anyone who replaced a member can rewrite its checksum in that same manifest,
and `sign` would then sign the replacement, which every production restore
would accept. The signature is your statement that you produced the archive.
Sign only archives you took yourself and moved over a trusted channel, into a
directory no other user can write — never a file at a shared or predictable
path such as `/tmp/latest.hearth-backup`.

```
hearth backup sign --input <archive> --key-file <key.pem> [--output <archive>]
```

| Flag | Default | Description |
|---|---|---|
| `--input`, `-i` | required | Archive to sign |
| `--key-file` | required | Ed25519 private key (PEM, PKCS#8) — from `backup keygen` or `openssl genpkey -algorithm ed25519` |
| `--output`, `-o` | `--input` | Where to write the signed archive; the input is replaced atomically by default |

**Exit codes:** `0` signed · `2` error (unreadable key, integrity failure, I/O).

---

### `hearth backup token`

Creates a token that can only make backups of a running server, through
`POST /admin/backup`. Writes it to a new file (mode `0600`; refuses to overwrite an
existing file) and prints the lines to add under `security.backup.tokens`. Talks to no
server. See [Scheduled backups](#scheduled-backups).

```
hearth backup token --name <name> --output <file>
```

**Exit codes:** `0` written · `2` error (bad name, or the file cannot be created).

---

### `hearth backup keygen`

Generates an Ed25519 key pair for signing archives. Writes the private key
(PEM, PKCS#8, mode `0600`; refuses to overwrite an existing file) and prints
the public `verify_key` to configure as `security.backup.verify_key`.

```
hearth backup keygen --output <key.pem>
```

**Exit codes:** `0` written · `2` error.

---

### `hearth backup inspect`

Prints a human-readable summary of the archive manifest without decompressing entity files. Useful for quick status checks before a restore.

```
hearth backup inspect --input <archive>
```

Output includes: archive version, creation timestamp, Hearth version, per-realm record counts, whether signing keys are present, whether the DEK is passphrase-protected, and whether the manifest is signed.

```bash
hearth backup inspect --input /backups/prod-2026-05-19.hearth-backup
```

---

## Recovery point objective (RPO)

> **Hearth has no point-in-time recovery.** There is no WAL archiving and no
> incremental backup. **Your recovery point is the last successful full
> backup** — everything written after it is lost in a disk-loss or
> datacenter-loss event.

State it to your stakeholders in these terms:

> With hourly backups, the maximum data loss window is **one hour plus the
> duration of one backup run.**

The general form is:

```
worst-case data loss  =  backup interval  +  duration of one backup run
```

The backup's duration counts because the recovery point is the **start** of the
run, not the end — see the consistency caveat below. Substitute your own
cadence: daily backups mean a worst case of just over 24 hours.

**Measure your own run duration** rather than assuming one; it scales with realm
size and is the only term in the formula that is not under your direct control.
Time a real backup on production-shaped data:

```bash
time curl -fsS -X POST -H "Authorization: Bearer $HEARTH_ADMIN_TOKEN" \
  -H "X-Realm-ID: 00000000-0000-0000-0000-000000000000" \
  "https://auth.example.com/admin/backup" -o timing-probe.hearth-backup
```

`$HEARTH_ADMIN_TOKEN` is a token for the system realm: create it in the console under
**API Tokens** (see [System-realm tokens](./clustering.md#system-realm-tokens)).

In the [restore drill](#restore-drill), `POST /admin/backup` of a realm with
1,000,000 users took 9.7 s, so the interval is the dominant term. The
[measured times](./disaster-recovery.md#measured-times) give the other sizes.
Confirm the duration during your [test-restore
drill](./disaster-recovery.md#test-restore-drill-checklist) and measure it again
as the realm grows.

**What this figure does and does not cover:**

| Failure | Data loss |
|---|---|
| Process crash / `kill -9`, disk intact | **Zero** — the WAL replays on startup |
| Single node lost in a 3-node cluster | **Zero** — surviving nodes hold the writes |
| Disk loss on a single-node deployment | **Last backup** (the formula above) |
| Whole-cluster or datacenter loss | **Last backup** (the formula above) |

WAL replay protects you from a crash, **not** from losing the disk: the WAL
lives in the data directory alongside the data, and it is truncated in place
when it rotates rather than being retained as history. It is not a recovery
source beyond the current segment, and it is never shipped off-host.

### Referential consistency — one snapshot per backup

An export reads each entity type at a different moment during the run (users
and their credentials first, then clients, roles, and so on). A concurrent write could
tear the archive: for example, a role assignment that refers to a user created
*after* the export read the users. To prevent this, `POST /admin/backup` takes
one **storage snapshot** at its start and reads every realm from it (#643).
The archive is therefore one point in time across all its realms, and every
reference (an assignment's subject, a credential's user) resolves within the
same archive.

The snapshot holds every write that was acknowledged before the backup started,
and no write that started after it. A write that runs at the moment the backup
starts is in the archive whole or not at all.

**Writes continue during a backup.** No write waits for the export: sign-ins,
token refreshes, sign-ups, admin changes and audit records go on as usual, and
the backup refuses none of them. Reads continue too. To take the snapshot, the
server writes its in-memory write buffer to a new SST file. Writes wait for
that only as long as for any other buffer flush: the swap of the buffer, not
the file write.

**Costs.**

- **Disk.** The snapshot keeps the SST files that it reads. If compaction
  replaces them during the backup, the server frees their disk space only when
  the backup ends. Keep free disk space for at least one more copy of the data
  directory's SST files while a backup runs.
- **Memory.** The export does not hold a realm in memory (#866). It reads
  the records one at a time from the snapshot, and it encrypts each member in
  chunks of 64 KiB. The response streams the archive file. The extra memory
  of a backup is a few MiB, whatever the number of users. A restore does
  not hold a realm in memory either (#867).
- **Temporary disk space.** The server writes the archive to the system
  temporary directory (`$TMPDIR`) before it sends it. It also writes each
  member, encrypted, to a temporary file before it adds the member to the
  archive. A restore through the API first writes the
  uploaded archive there. Do not put this directory on the data volume: an
  archive that fills the data volume stops all writes. The shipped Docker
  Compose file uses a volume of its own (`hearth_tmp`), and the Helm chart an
  `emptyDir` of at most `tmpSizeLimit` (default `4Gi`; Kubernetes restarts a pod
  that uses more). Keep free space there for the archive plus its largest member
  (usually `users.ndjson`, about the size of the archive for a realm with
  many users). The files have no name, so nothing stays behind after a crash.
- **Limits.** `POST /admin/backup/restore` accepts an upload of at most
  `operational.max_restore_upload_mb` (default 1024) and answers `413` above
  that. `hearth backup restore` has no such limit. The manifest of an archive has at
  most 16 MiB, enough for several thousand realms; a backup that would need more
  is refused when it is made: back up the realms in several archives. An
  archive with PAX headers is refused, so pack one that you unpacked again with
  `tar --format=gnu`, and compress it without `zstd --long` or `--ultra`.
  The unpacked size of an archive has no limit: a small archive can unpack to
  many records and keep one core busy for a long time. Its memory stays bounded.
  So restore only archives that you trust.
- **One extra SST file** per backup, which normal compaction merges.

The snapshot is **single-node**: it is the state of the node that runs the
backup. Multi-node export consistency is not provided (clustering is
EXPERIMENTAL — see the clustering guide). The offline CLI (`hearth backup
create` against a stopped node's data directory) reads a snapshot in the same
way; it has no concurrent writer.

### Not available

You cannot restore to an arbitrary point in time. A restore brings back the
moment of one backup. There is no WAL archiving and no incremental backup.

---

## Backup strategy recommendations

### Scheduled backups

> **A running server holds an exclusive lock on its data directory.**
> `hearth backup create --data-dir <live dir>` will fail with
> `data directory '...' is already locked by another process` (exit code 2)
> while `hearth serve` is running. The CLI is for **offline** data directories
> only — a stopped node, or a copy of one.

To back up a **live** server, use the admin HTTP endpoint, which runs inside the
server process and needs no lock. Give the job a token that can only make backups:

```bash
sudo hearth backup token --name nightly --output /etc/hearth/backup-token
```

The command writes the token to a file that only its owner can read, and prints
the lines for `hearth.yaml`. They hold a hash of the token, not the token:

```yaml
security:
  backup:
    tokens:
      nightly: "0000000000000000000000000000000000000000000000000000000000000000"
```

Add them on every node, run `hearth config reload` on every node, and let a job call a script like this.
It runs as `root`, who owns the file. `printf` hands the token to `curl` outside the command
line, where other users of the host could read it:

```bash
#!/bin/sh
# /usr/local/sbin/hearth-backup, with this line in /etc/cron.d/hearth-backup:
# 0 * * * * root /usr/local/sbin/hearth-backup >> /var/log/hearth/backup.log 2>&1
printf 'header = "Authorization: Bearer %s"' "$(cat /etc/hearth/backup-token)" |
  curl -fsS -X POST --config - "http://127.0.0.1:8420/admin/backup" \
    -o "/backups/hearth-$(date +%FT%H).hearth-backup"
```

The token has no end date, so the job does not need a new one. It opens this one
endpoint: it cannot restore a backup, read a user or change a setting. The archive that
it makes holds every realm and is encrypted with the server's
`HEARTH_BACKUP_PASSPHRASE`, so whoever steals the token still needs the passphrase
to read a backup. Keep the two in different places. To revoke the token, remove its line from
`hearth.yaml` on every node and run `hearth config reload` on every node. The token is revoked
on a node only when its reload answers `hearth.yaml is applied`. A file with an error is not
loaded: the old settings stay, and the token keeps working. The audit log names it as `backup_token:nightly`.

An administrator's token works too. It needs the `hearth.export` permission in addition to
an admin permission: `hearth.admin` itself for a system-realm caller, whose export covers
every realm. Either way the endpoint allows **10 calls per hour** for each user and for each
backup token, which caps how tight a cadence you can schedule. A request that is refused with
`403` does not count.

The server holds no signing key, so these archives are **unsigned**, and a
production restore refuses them until they are signed. Sign each one on the
backup host as part of the same job (see
[Verifying backups](#verifying-backups)).

Use the CLI form only against a data directory no server is using. As a script
for a nightly job of root, with the unit from `deploy/systemd`:

```bash
#!/bin/sh
systemctl stop hearth
systemd-run --pipe --wait --uid=hearth --gid=hearth \
  --property=EnvironmentFile=/etc/hearth/hearth.env \
  /usr/local/bin/hearth backup create --config /etc/hearth/hearth.yaml \
  --data-dir /var/lib/hearth/data \
  --output "/backups/hearth-$(date +%F).hearth-backup" \
  --sign-key /etc/hearth/backup-signing.pem
status=$?
systemctl start hearth
exit $status
```

The server is down for as long as the command runs. `hearth.env` must hold
`HEARTH_MASTER_KEY`, `HEARTH_KEK` and `HEARTH_BACKUP_PASSPHRASE`. The user
`hearth` must be able to read the signing key and to write to `/backups`.

Rotate old archives with a retention tool (e.g., `find /backups -name "*.hearth-backup" -mtime +30 -delete`).

### Cluster deployments

Cluster mode is experimental ([Clustering Guide](./clustering.md)). In a
multi-node cluster, **take backups from the leader**, and only while its
`/readyz` answers `200`. A follower is behind the leader by up to
`cluster.read_lag_threshold_ms`, so its archive can miss the latest writes and
revocations, and nothing in the archive tells you. A node out of contact with
the leader refuses the admin token with `503`
([CONSISTENCY.md](https://github.com/hearth-auth/hearth/blob/main/docs/dev/CONSISTENCY.md) R2, V2), but an export that started
while it was in contact runs to the end.

Find the leader with `GET /admin/cluster/status` (`"role":"leader"`), then
point the `POST /admin/backup` call at that node's own address. A
running node holds the exclusive lock on its data directory, so the CLI form
does not work against it.

### Verifying backups

Always verify after creation and before storing off-site. `hearth backup verify`
reads only the archive, so it works regardless of which path produced it and
does not touch the data directory:

```bash
# A private (0700) staging directory: `sign` vouches for whatever file sits at
# the path it is given, so no other user may be able to write that path.
STAGE=$(mktemp -d) || exit 1
trap 'rm -rf "$STAGE"' EXIT
ARCHIVE="$STAGE/hearth-$(date +%F-%H%M%S).hearth-backup"

printf 'header = "Authorization: Bearer %s"' "$(cat /etc/hearth/backup-token)" \
  | curl -fsS -X POST --config - "http://127.0.0.1:8420/admin/backup" -o "$ARCHIVE" \
  && hearth backup verify --input "$ARCHIVE" \
  && hearth backup sign --input "$ARCHIVE" \
       --key-file /etc/hearth/backup-signing.pem \
  && mv "$ARCHIVE" /backups/
```

`verify` and `sign` here establish integrity and then origin only because this
job downloaded the archive itself, over HTTPS from the server, into a
directory only it can write. Do not point `sign` at an archive you did not
produce this way.

An unverified backup is not a backup. Fold the `verify` step into the same
job so a corrupt archive fails the run loudly instead of sitting
undetected until a restore.

### Monitoring backups

`/metrics` exports `hearth_backup_last_success_timestamp_seconds{source}`: the
Unix time of the last successful backup of each source. The value is `0` if no
backup of that source completed.

| `source` | Set by | Stored in |
|---|---|---|
| `online` | a `POST /admin/backup` that built its archive | `<data_dir>/backup-last-success-online` |
| `offline` | a `hearth backup create` that wrote its archive | `<data_dir>/backup-last-success-offline` |

The server reads both files at each scrape, so a backup that the CLI took while
the server was stopped shows after the next start. The alert
`HearthBackupTooOld` in `deploy/monitoring/` fires when the newest backup of
either source is more than 26 hours old (see
[deploy/monitoring/README.md](https://github.com/hearth-auth/hearth/blob/main/deploy/monitoring/README.md)).

The `online` time records that the server built the archive. It does not
record that your job downloaded, verified, signed and stored it. Monitor the
exit status of the backup job too.

### Restoring to a new node

```bash
# 1. Install Hearth on the new node
# 2. Create an empty data directory
mkdir -p /var/lib/hearth/data

# 3. Restore (the config supplies security.backup.verify_key)
hearth backup restore \
  --input /backups/prod-2026-05-19.hearth-backup \
  --config /etc/hearth/hearth.yaml \
  --data-dir /var/lib/hearth/data

# 4. Give the files to the user that runs the service (`hearth` in the systemd install)
chown -R hearth:hearth /var/lib/hearth/data

# 5. Start the server as that user
hearth serve -c /etc/hearth/hearth.yaml
```

For cluster mode, restore once into one empty data directory and copy that directory to **every** node before the cluster first starts; never restore into a cluster that has already started (its start-up has created every declared realm under a new id), and never run the restore once per node (each run writes its own keys, so the nodes would diverge). The upgrading guide's [rebuild procedure](./upgrading.md#cluster-purged-log-upgrade) gives the steps. `hearth backup restore` refuses a data directory that holds `raft.db`, because the restored rows would exist on that node only. The same holds for `hearth migrate` and `hearth rbac orphans purge`; their dry runs stay allowed.

A backup is not the way to replace one failed node of a running cluster. Do not restore into it, and do not start it with an empty data directory under its old ID: the data directory holds `raft.db`, so that node would have forgotten its Raft vote ([CONSISTENCY.md](https://github.com/hearth-auth/hearth/blob/main/docs/dev/CONSISTENCY.md) G9). While a majority of the voters still runs, replace the failed node with one that has a new node ID: see [Replace a dead voter](./clustering.md#replace-a-dead-voter). When the majority is lost, recover the whole deployment from a backup: one node, or a rebuilt cluster.

### Restore drill

One node, with backup and restore, is the supported deployment shape. The
**Restore drill** workflow (`.github/workflows/restore-drill.yml`) tests that shape
at size every week, and on demand. It does these steps on a GitHub-hosted runner:

1. It starts a release build of Hearth in production mode: TLS, fsync, a
   key-encryption key and `HEARTH_MASTER_KEY`.
2. It imports 1,000,000 users into one realm through `POST /admin/users/import`.
   Each imported user gets the same `password_hash`: one PBKDF2-SHA256 hash of a
   random password, so each user has a password credential.
   Through the admin API it also creates five users, a role, an assignment of the
   role, an OAuth client with a secret, and a webhook subscription. The realm admin
   and three other seed users in `hearth.yaml` have passwords.
3. It takes a backup as [Verifying backups](#verifying-backups) shows:
   `POST /admin/backup`, then `hearth backup verify` and `hearth backup sign`. This
   is the path for a live server, so the backup needs no downtime.
4. It stops the server and moves the data directory away. It restores the archive
   into an empty data directory with `hearth backup restore --verify-key`, as
   [Restoring to a new node](#restoring-to-a-new-node) shows. Then it starts the
   server again with the same config.
5. It compares the restored server with the original. Any difference fails the job:
   - the number of users in the realm;
   - every field that `GET /admin/users/{id}` returns, for every 1,000th imported
     user, the last one, the five users and the seed users;
   - the user that `GET /admin/users?email=` finds for each of these users;
   - a sign-in of each user with a password, with the same `sub` as before;
   - a sign-in of five sampled imported users before the backup, and of five other
     sampled imported users after the restore, with the imported password. Each
     must sign in as its own user. The first sign-in replaces the imported hash
     with an Argon2id hash, so the users of the second group still have the
     imported hash when the restore runs;
   - the realm JWKS;
   - an access token that the client got before the backup. Its signature must
     verify with the restored JWKS. The restored server must also call it active,
     unless the token expired before the check;
   - the client record, a `client_credentials` grant with the secret, and the
     refusal of the grant without the secret;
   - the role and the assignment;
   - the webhook subscription. A run started by hand with `require_webhooks` off
     only gives a warning when the restore loses it.

   The drill does not compare custom attributes, because the admin API does not
   return them per user.

**Where the times are.** The job summary and the `restore-drill-<run id>` artifact
(`timings.json`, kept for 90 days) give the time of each step: the seed (the import
and the known data), `POST /admin/backup`, `verify`, `sign`, the restore, and the
start until `/readyz` answers 200. They also give the archive size and the size of the data directory.
The recovery time is the restore plus the start. It does not include the time to
get a host and to copy the archive to it. The runner has 4 CPUs and 16 GB of
memory. Your hardware gives different times, so measure on it too. The DR guide
gives the [measured times](./disaster-recovery.md#measured-times) for 250,000,
500,000 and 1,000,000 users.

**Run the same drill on your own data.** Use a spare host that has no network path
to your production data directory.

1. Before the backup, record what you will compare: the realm JWKS
   (`/realms/<realm>/.well-known/jwks.json`), some user ids with their
   `GET /admin/users/{id}` records, a known user who can sign in, and the
   `client_id` and secret of a confidential client.
2. Take a backup as your schedule does, and record how long it takes.
3. On the spare host, use the same `hearth.yaml`, `HEARTH_MASTER_KEY`,
   `HEARTH_KEK` and `HEARTH_BACKUP_PASSPHRASE`. Restore into an empty data
   directory, and record how long the
   restore takes. Every 10 seconds, `hearth backup restore` logs a `restore progress`
   line with the pass (`check`, then `import`), the archive member, the records
   handled so far, the rate and the elapsed time, and a `restore pass done` line
   at the end of each pass. A restore whose lines stop coming is stuck, not slow.
4. Start the server, and record the time until `/readyz` answers 200.
5. Compare. The JWKS and the user records must be equal. The known user must sign
   in. The client must get a token with its secret, and it must be refused without
   it. The [test-restore drill checklist](./disaster-recovery.md#test-restore-drill-checklist)
   gives the commands.

To time the drill on your own hardware with synthetic data, run
`loadtest/live/restore-drill.sh <hearth binary> <out dir>` on a Linux host with
passwordless sudo and no Hearth install. `USERS` sets the number of users.

---

## What is NOT backed up

For the entity families inside a realm that do not round-trip, see
[What a backup does not carry](#what-a-backup-does-not-carry) — that list is the
one that costs you data.

| Excluded | Why |
|---|---|
| Active sessions | Sessions are short-lived; users re-authenticate after restore |
| Tokens revoked after the backup | The archive carries the revocations that existed when it was made (`revocations.ndjson`), and the restored server keeps them. Revoke later ones again, or rotate the signing key of the realm |
| Raft log (`raft.db`) | It belongs to one node of one cluster; the writes in it are in the store too, or in the store of the other nodes |
| Audit events | Excluded by default; use `--include-audit` if compliance requires it |

A job that copies the data directory of a stopped node has to run as the user that runs Hearth, or as
root: `raft.db` is readable for that user only.
