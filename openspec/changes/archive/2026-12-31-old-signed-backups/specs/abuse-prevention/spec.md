## MODIFIED Requirements

### Requirement: A-30 Backup and export hardening
Every data-export endpoint (`POST /admin/backup`, `GET /admin/users/export`, `GET /ui/admin/realms/{realm}/audit/export`, the user export of the admin console) and `POST /admin/backup/restore` SHALL require the caller's token, or the account of a console session, to carry `hearth.export` in addition to an admin permission (`hearth.admin`, or the sub-admin permission the endpoint accepts). A missing permission SHALL answer `403 Forbidden`. A backup token is the exception for `POST /admin/backup` (see "Backup-only token").

- **Restore and system-wide backup.** Every backup restore, and every backup export by a system-realm caller, SHALL require `hearth.admin` itself; a sub-admin holding `hearth.export` SHALL receive `403`.
- **Seeding.** `hearth.export` SHALL be seeded in every realm and included in the `realm.admin` role by default.
- **Rate limit.** Exports SHALL be limited to 10 per user per hour (`security.backup.export_rate_limit`), counted per user or per backup token and not per IP, for the REST API and the admin console together. Over the limit the response SHALL be `429 Too Many Requests`. The checks of the caller's permissions SHALL run first, so a caller without them sees `403`, never `429`, and spends no quota. A `POST /admin/backup` that names a realm that the caller may not export SHALL answer `403` and SHALL count against the quota.
- **Restore signature.** A backup manifest SHALL carry `detached_signature_b64`, a base64url Ed25519 signature over the manifest's canonical bytes (the manifest JSON without that field and without whitespace between its tokens). The check SHALL take these bytes from the text in the archive, so an archive that an earlier release of the same archive format signed SHALL verify, and a manifest with a member that was added, removed or changed after signing SHALL NOT, also when this release does not know the member. `security.backup.verify_key` SHALL hold the base64url-encoded 32-byte Ed25519 public key. A refused restore over HTTP SHALL answer `400` with `error` = `missing_manifest_signature` or `invalid_manifest_signature`, and the CLI SHALL exit `2`. Nothing SHALL override a configured key, and the CLI SHALL refuse `--skip-verify` alongside one. When no key is configured, restore SHALL be refused outside dev mode with `error` = `backup_verify_key_not_configured` over HTTP; the HTTP route SHALL have no override, the CLI SHALL accept `--allow-unsigned` as an explicit opt-in, and a `--dev` server SHALL restore with a warning. Both restore paths SHALL import from one private, unlinked copy of the archive, so the bytes imported are the bytes verified. `hearth backup create --sign-key <key.pem>` and `hearth backup sign` SHALL sign the canonical bytes, and `hearth backup keygen` SHALL generate a signing key.
- **Watermark.** Every export that passes these checks SHALL emit a `RealmExportWatermarked` audit event before any export data is produced, with `action` `realm_export_watermarked`, `resource_type` `export`, `resource_id` a unique export UUID, `metadata.export_id` the same UUID, `metadata.export_type` `backup`, `users` or `audit`, and `metadata.realm_slug` when a realm filter was applied or the export comes from the admin console.

| Control | Failure mode |
|---------|--------------|
| `hearth.export` permission check | Fail-closed (`403`) |
| Per-export rate limit | Fail-closed (`429`) |
| Restore signature verification | Fail-closed (`400`) |
| Watermark emit failure | Fail-open (logged only) |

#### Scenario: A token without the export permission
- **WHEN** a token with `hearth.admin` but without `hearth.export` calls `POST /admin/backup`
- **THEN** the response is `403` and no export quota is spent

#### Scenario: The eleventh export in an hour
- **WHEN** one user makes an eleventh export inside one hour
- **THEN** the response is `429`

#### Scenario: Unsigned archive with a configured key
- **WHEN** `security.backup.verify_key` is set and an archive without a signature is restored over HTTP
- **THEN** the response is `400` with `error` = `missing_manifest_signature`

#### Scenario: An archive that an earlier release signed
- **WHEN** an archive that release 4.18.7 signed is restored with the matching verify key
- **THEN** the signature verifies and the restore runs

#### Scenario: A member added to a signed manifest
- **WHEN** a member is added to the manifest of a signed archive, with any value and also one unknown to this release
- **THEN** the restore is refused as `invalid_manifest_signature`
