## ADDED Requirements

### Requirement: A refused sign-in does not show whether the account exists
The sign-in page SHALL answer a refused email and password at a multiple of 500 ms after the request arrived, for a known address and for an unknown one. For an unknown address the server SHALL verify the password against a comparison hash that has the realm's current Argon2id cost. The wait SHALL NOT hold a place in the password-hashing gate.

#### Scenario: An imported account and an unknown address
- **WHEN** a wrong password is sent for an account with an imported bcrypt hash and for an address without an account
- **THEN** both answers are `401` and neither comes before 500 ms

#### Scenario: The realm's cost changes
- **WHEN** an operator raises `password_memory_cost`
- **THEN** the next sign-in with an unknown address costs as much as one with a password that was hashed after the change

## MODIFIED Requirements

### Requirement: A-18 Session lifecycle policy
A realm SHALL be able to set an idle timeout and an absolute timeout for sessions, and a session past either deadline SHALL be rejected on the read path. The keys SHALL be `auth.session_idle_timeout_secs` and `auth.session_absolute_timeout_secs` globally, with per-realm overrides `realms.<name>.session_idle_timeout_secs` and `realms.<name>.session_absolute_timeout_secs`; `null` (the default) SHALL disable each timeout. Concurrent sessions per user SHALL be capped by `auth.session_max_concurrent`, overridden per realm by `realms.<name>.session_max_concurrent`; absent at both levels means unlimited. `session_over_limit_policy` (global, per-realm override) SHALL decide what happens at the cap: `reject_new` (the default) refuses the new session, and `evict_oldest` ends the user's oldest sign-in together with the sessions of the apps opened from it. The cap SHALL count sign-ins only: the session of an app and an operator token take no place. Any other value SHALL fail configuration parsing.

- Idle timeout: a session SHALL be rejected when `now ≥ last_used_at + idle_timeout_secs`. A token refresh and the use of a page with the session cookie SHALL count as use. The server MAY record the use of a page only once a minute, or once in a tenth of the idle timeout when that is shorter.
- Absolute timeout: a session SHALL be rejected when `now ≥ signed_in_at + absolute_timeout_secs`. Use and refreshes SHALL NOT reset it. For the session of an app, `signed_in_at` SHALL be the time at which the user signed in to the browser session that approved the app.
- Lifetime: a refresh SHALL extend a session by the realm's `session_ttl`. The use of a page SHALL NOT extend it.
- The deadlines SHALL be embedded in the session record. A lower limit SHALL also apply to sessions that exist already, at their next use. The read path SHALL take the realm's limits from memory. An operator token SHALL keep the lifetime it was issued with.
- The session of an app SHALL NOT be stored when the browser session that approved it ends at that moment.

| Mechanism | Effect | Audit |
|-----------|--------|-------|
| Read-path rejection | The lookup returns no session (fail-closed) and drops it from the in-process cache; the caller answers `401` | None on the read path |
| Background eviction sweep | Marks the session revoked in storage and bumps the session version | `session_evicted` |
| Refresh of an expired session | Returns an error and extends nothing | None |

The `session_evicted` audit event SHALL be emitted only by the background sweep, with `reason` (`"idle_timeout"` or `"absolute_timeout"`), `session_id`, `user_id` and failure policy `LogOnly`. When neither timeout is configured, the existing TTL SHALL govern (fail-open). Removing a timeout from config SHALL NOT retroactively release existing sessions: a session keeps the deadlines embedded at its creation.

#### Scenario: An idle session
- **WHEN** a session is not used for longer than `idle_timeout_secs`
- **THEN** token validation for it answers `401`
- **AND** the next background sweep writes a `session_evicted` event with `reason` `idle_timeout`

#### Scenario: An active session reaches the absolute cap
- **WHEN** a session is refreshed regularly but is older than `absolute_timeout_secs`
- **THEN** it is rejected

#### Scenario: The session timeout keys load
- **WHEN** `hearth.yaml` sets `auth.session_idle_timeout_secs: 3600`
- **THEN** the server starts
- **AND** a session left idle for more than an hour is rejected

#### Scenario: A user works in the browser
- **WHEN** the idle timeout is 30 minutes and a signed-in user opens a page every 20 minutes
- **THEN** the user stays signed in until the session's lifetime ends

#### Scenario: A limit is lowered
- **WHEN** an administrator lowers the idle timeout, the absolute timeout or `session_ttl`, and a session that exists already is past the new limit
- **THEN** its next use is rejected

#### Scenario: One sign-in and several apps
- **WHEN** the cap is `1` and a signed-in user opens three apps
- **THEN** each app gets its tokens and the browser stays signed in

#### Scenario: An app opened late
- **WHEN** the absolute timeout is 60 minutes and a user opens an app 50 minutes after signing in
- **THEN** the app's refresh is refused 60 minutes after the sign-in

### Requirement: P-1 CAPTCHA provider with a Turnstile adapter
Public authentication forms SHALL support a pluggable CAPTCHA provider, with Cloudflare Turnstile as the reference adapter. When a provider is configured, the widget SHALL be injected at the `<!-- captcha-widget-slot -->` marker of the registration form and the forgot-password form, and the server SHALL verify the response token against the provider's siteverify API before it processes the form. The provider SHALL be consulted off the hot path. The Content-Security-Policy of a page that shows the widget SHALL allow the provider's origins as script and frame sources, and no other page SHALL allow them.

| Condition | Outcome |
|-----------|---------|
| Empty token | Fail-closed: the form is refused |
| Transport or provider error | Fail-open: the form proceeds, and a `warn` is logged |
| No provider configured | The no-op provider passes every check |

The provider SHALL be configured under `security.captcha` with `provider: turnstile`, `turnstile.site_key` and `turnstile.secret_key`; operators SHOULD supply the secret through `HEARTH_TURNSTILE_SECRET_KEY` rather than the file.

#### Scenario: A bot skips the widget
- **WHEN** Turnstile is configured and a registration is submitted with an empty CAPTCHA token
- **THEN** the registration is refused

#### Scenario: Cloudflare is unreachable
- **WHEN** the siteverify call fails at the transport level
- **THEN** the form proceeds and a warning is logged

#### Scenario: The browser may load the widget
- **WHEN** Turnstile is configured and a user opens the registration page or the forgot-password page
- **THEN** the page's Content-Security-Policy allows the provider's origin
