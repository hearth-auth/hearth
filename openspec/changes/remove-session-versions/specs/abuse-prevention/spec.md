## MODIFIED Requirements

### Requirement: A-18 Session lifecycle policy
A realm SHALL be able to set an idle timeout and an absolute timeout for sessions, and a session past either deadline SHALL be rejected on the read path. The keys SHALL be `auth.session_idle_timeout_secs` and `auth.session_absolute_timeout_secs` globally, with per-realm overrides `realms.<name>.session_idle_timeout_secs` and `realms.<name>.session_absolute_timeout_secs`; `null` (the default) SHALL disable each timeout. Concurrent sessions per user SHALL be capped by `auth.session_max_concurrent`, overridden per realm by `realms.<name>.session_max_concurrent`; absent at both levels means unlimited. `session_over_limit_policy` (global, per-realm override) SHALL decide what happens at the cap: `reject_new` (the default) refuses the new session, and `evict_oldest` evicts the user's oldest session. Any other value SHALL fail configuration parsing.

- Idle timeout: a session SHALL be rejected when `now ≥ last_refreshed_at + idle_timeout_secs`. Each `refresh_session()` SHALL reset it.
- Absolute timeout: a session SHALL be rejected when `now ≥ created_at + absolute_timeout_secs`. Refreshes SHALL NOT reset it.
- Both deadlines SHALL be embedded in the session record at creation, so the read path needs no realm-config lookup.

| Mechanism | Effect | Audit |
|-----------|--------|-------|
| Read-path rejection | The lookup returns no session (fail-closed) and drops it from the in-process cache; the caller answers `401` | None on the read path |
| Background eviction sweep | Marks the session revoked in storage | `session_evicted` |
| `refresh_session()` on an expired session | Returns an error and writes nothing | None |

The `session_evicted` audit event SHALL be emitted only by the background sweep, with `reason` (`"idle_timeout"` or `"absolute_timeout"`), `session_id`, `user_id` and failure policy `LogOnly`. When neither timeout is configured, the existing TTL SHALL govern (fail-open). Removing a timeout from config SHALL NOT retroactively release existing sessions: a session keeps the deadlines embedded at its creation.

#### Scenario: An idle session
- **WHEN** a session is not refreshed for longer than `idle_timeout_secs`
- **THEN** token validation for it answers `401`
- **AND** the next background sweep writes a `session_evicted` event with `reason` `idle_timeout`

#### Scenario: An active session reaches the absolute cap
- **WHEN** a session is refreshed regularly but is older than `absolute_timeout_secs`
- **THEN** it is rejected

#### Scenario: The session timeout keys load
- **WHEN** `hearth.yaml` sets `auth.session_idle_timeout_secs: 3600`
- **THEN** the server starts
- **AND** a session left idle for more than an hour is rejected
