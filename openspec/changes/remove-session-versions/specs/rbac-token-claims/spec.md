## MODIFIED Requirements

### Requirement: Revocation propagation depends on the mode
Revoking a refresh token or a session SHALL NOT immediately invalidate access tokens already issued in `embedded` mode: their permissions persist until `access_token_ttl` expires (default 15 minutes). In `introspection` and `decision` modes, a revocation SHALL be reflected by the next `/introspect` or `/oauth/authorize` call, which re-checks session liveness. Operators who need tighter bounds in `embedded` mode configure a shorter `access_token_ttl`.

#### Scenario: A session is revoked under each mode
- **WHEN** a user's session is revoked while an access token is outstanding
- **THEN** an `embedded` resource server keeps accepting the token until it expires
- **AND** the next introspection or decision call for that token denies it

## REMOVED Requirements

### Requirement: Session-version claim and delta feed
**Reason**: No configuration key or API could switch session versions on, so no released server ever issued an `sv` claim.
**Migration**: Use `introspection` or `decision` mode where a revocation must take effect at once, or a shorter `access_token_ttl`.

### Requirement: Session-version freshness at resource servers
**Reason**: No configuration key or API could switch session versions on, so no released server ever issued an `sv` claim.
**Migration**: Use `introspection` or `decision` mode where a revocation must take effect at once, or a shorter `access_token_ttl`.
