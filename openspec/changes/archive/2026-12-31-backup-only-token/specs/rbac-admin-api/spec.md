## MODIFIED Requirements

### Requirement: Every RBAC endpoint has a realm context
Every RBAC endpoint SHALL take its realm from the `X-Realm-ID` header. A request to an `/admin/*` route without `X-Realm-ID` SHALL be answered `400` with `{"error": "missing X-Realm-ID header"}`, before any authentication result. The one exception is `POST /admin/backup` with a backup token (`abuse-prevention`, "Backup-only token"); a build with the feature `dev-endpoints` also serves `POST /admin/bootstrap` without the header. An unknown path answers `404` and an unknown method `405`, with or without the header. The bearer token SHALL belong to the realm the header names.

#### Scenario: An admin call without the header
- **WHEN** an admin calls `GET /admin/roles` with a valid token and no `X-Realm-ID`
- **THEN** the response is `400` with `missing X-Realm-ID header`

#### Scenario: An admin targets another realm
- **WHEN** an admin manages a realm other than the one its token was issued in
- **THEN** the request names the target realm in `X-Realm-ID`, and Hearth acts only on that realm
