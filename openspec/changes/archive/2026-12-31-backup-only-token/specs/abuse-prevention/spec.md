## ADDED Requirements

### Requirement: Backup-only token
Besides the tokens that A-30 allows, `POST /admin/backup` SHALL accept a backup token whose SHA-256 `security.backup.tokens.<name>` holds.

- **Reach.** A backup token SHALL open `POST /admin/backup` only. Every other route SHALL refuse it as an invalid credential. It covers every realm, or the realm that `?realm=` names. A request whose `X-Realm-ID` names a realm other than the system realm SHALL answer `403`.
- **Lifetime.** A backup token SHALL have no end date. It SHALL end when a start or a reload loads a `hearth.yaml` without its hash, also when another part of that file cannot be applied. In a cluster this holds for each node by itself: a node SHALL take the token until that node loads the file. A file that is not loaded SHALL change nothing. A new token SHALL need no restart.
- **Storage.** Hearth SHALL keep only the SHA-256, SHALL compare it in constant time, and SHALL NOT write the token or its hash to the store, to an archive or to the log.
- **Creation.** `hearth backup token` SHALL make the token from 128 random bits or more and write it to a new file with mode `0600`. The configuration check SHALL refuse a value that is not a SHA-256. A backup token that stands anywhere in `hearth.yaml` SHALL NOT appear in an error, in the log, in the answer to a reload or in the console.
- **Limits and records.** Each backup token SHALL have its own export quota (`security.backup.export_rate_limit`). Each call that is not refused SHALL emit the watermark of A-30 with the actor `backup_token:<name>`, before any data is produced.

#### Scenario: A scheduled backup
- **WHEN** a job calls `POST /admin/backup` with a configured backup token and no `X-Realm-ID`
- **THEN** the response is an archive of every realm, and the audit log names the token

#### Scenario: The token on another route
- **WHEN** a request with a valid `X-Realm-ID` to `POST /admin/backup/restore` or to any other admin route carries a backup token
- **THEN** the response is `401`

#### Scenario: Revocation
- **WHEN** the line of a token is taken out of `hearth.yaml` and the file is reloaded
- **THEN** the next call with that token answers `401`
