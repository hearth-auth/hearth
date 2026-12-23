## Why

Session versions (the `sv` claim, its delta feed and the SDK caches) were specified as an opt-in,
but no `hearth.yaml` key, admin API or console setting could switch them on. The guide told
operators to use them in an incident, where every call answered `404`. Nothing depends on it,
so the feature goes instead of being finished.

## What Changes

- **BREAKING** `GET /oauth/session-versions`, `GET /oauth/session-versions/snapshot`,
  `POST /admin/sessions/{id}/sv-bump` and `POST /admin/realms/{id}/sv-bump-all` are removed.
- **BREAKING** The seed permission `hearth.sv_feed` and the error code
  `HEARTH_SESSION_VERSION_DISABLED` are removed.
- **BREAKING** The SDKs drop the session-version cache.
- The disaster-recovery guide says what a signing-key rotation does to tokens already issued.

Where a revocation must take effect at once, use the `introspection` or `decision` mode. In
`embedded` mode the bound stays `access_token_ttl`.

## Capabilities

### Modified Capabilities
- `rbac-token-claims`: the two session-version requirements go.
- `rbac-admin-api`: `hearth.sv_feed` leaves the seed permissions and the seed roles.
- `abuse-prevention`: the eviction sweep no longer raises a version.
- `dpop`, `oidc-provider`: the feed routes leave the route lists.
- `sdk-support-contract`: the session-version cache goes.

## Impact

Server, admin API, generated admin clients, SDKs, guides. Stored realms and tokens need no
migration: a stored `session_version` setting is ignored.
