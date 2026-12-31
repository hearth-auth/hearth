# abuse-prevention Specification

## Purpose
Every live abuse guard, by its A-N or P-N identifier: limits, defaults, configuration and failure behaviour. `scripts/check-abuse-coverage.sh` requires a `tests/abuse_*.rs` test for every A-N id in this spec.

## Requirements

### Requirement: Abuse guards are opt-in and run before password hashing
The guards listed below, except A-12 and A-53, SHALL be off by default. A-12 SHALL always be on for `POST /ui/device`. A-53 SHALL be on unless `security.device_cookies.enabled` is `false`. A disabled guard SHALL be constructed in its no-op form and SHALL allow every request, so upgrading changes no behaviour until an operator enables a guard. The login-form guards SHALL run before a permit is taken from the Argon2 admission gate, so rejected traffic consumes no hashing capacity. Every refusal by a login-form guard SHALL render the one generic sign-in failure page, so no guard is an account-enumeration oracle. A-9 is no login-form guard: it SHALL answer `403` before any account is looked up, the same for every address with or without an account. One exception applies: when a CAPTCHA provider is configured, a caller that A-3, A-16 or A-54 challenges SHALL see the login page again with the provider's widget (see A-16). That page SHALL be the same whether or not the submitted address has an account.

| Guard | Where it is consulted |
|-------|-----------------------|
| A-3 distributed-attack detector | login form, before the admission gate; `POST /v1/{realm}/auth/magic-link` |
| A-9 tenant CIDR policy | every public authentication request, before anything else (see A-9) |
| A-16 CAPTCHA challenge state | login form, before the admission gate; `POST /v1/{realm}/auth/magic-link`; passkey sign-in completion (`POST /webauthn/auth/complete` and the login page's `POST .../login/passkey-complete`) |
| A-53 device cookies | login form, before the admission gate (classifies the attempt as trusted or untrusted); every completed sign-in on the hosted pages (issues the cookie) |
| A-54 challenge under KDF pressure | login form, before the admission gate |
| A-4 outbound volume shield | self-service verification and password-reset sends |
| A-50 cross-realm aggregation cap | self-service verification and password-reset sends |
| A-12 adaptive backoff | `POST /ui/device` approval guard |

#### Scenario: No guard is configured
- **WHEN** `hearth.yaml` enables none of the guards above
- **THEN** login, registration and outbound mail behave exactly as they do without the guards, except that A-53 issues and checks device cookies

#### Scenario: A guard refuses a login
- **WHEN** a login-form guard refuses a sign-in attempt, and no CAPTCHA provider is configured
- **THEN** the response is the same generic sign-in failure page that a wrong password gets
- **AND** no Argon2 work is done for the attempt

#### Scenario: A challenged login sees the widget when a provider is configured
- **WHEN** a CAPTCHA provider is configured and A-3, A-16 or A-54 challenges a login-form attempt
- **THEN** the response is the login page with the provider's widget at `<!-- captcha-widget-slot -->`
- **AND** the page is the same for an address with an account and for one without
- **AND** no Argon2 work is done for the attempt

### Requirement: A-2 Global request shaper
The server SHALL apply a per-client and a per-realm request-rate limit to all public routes except the probes `/healthz` and `/readyz`, the static files under `/ui/static/` and the favicon, counted in a sliding one-second window. The shaper SHALL be on when `security.request_shaper` is absent. The defaults SHALL be 100 requests per second per IP and 1000 requests per second per realm. Both limits SHALL be configurable under `security.request_shaper` (`ip_rps`, `realm_rps`), where `0` disables that dimension. A shed request SHALL receive `429 Too Many Requests` with `Retry-After: 1` and a JSON body whose `limiter` field is `shaper`.

#### Scenario: One address floods the server
- **WHEN** one client address sends more than `ip_rps` requests in one second
- **THEN** the excess requests receive `429` with `Retry-After: 1`

#### Scenario: One realm is flooded from many addresses
- **WHEN** requests naming one realm exceed `realm_rps` in one second
- **THEN** the excess requests receive `429`, and requests to other realms are unaffected

#### Scenario: A probe shares its address with busy clients
- **WHEN** other requests from the address of a health probe are over `ip_rps`
- **THEN** `/healthz` and `/readyz` still answer the probe

### Requirement: A-3 Distributed-attack detector
The server SHALL count, in a rolling window, the distinct usernames tried from each source IP and the distinct source IPs that target each username, and SHALL challenge a login attempt when either count exceeds its threshold. Each counting bucket SHALL hold at most `2 × threshold` entries, so memory per key is bounded whatever the attack rate.

| Key (`security.distributed_attack_detector.*`) | Default | Meaning |
|-----|---------|---------|
| `enabled` | `false` | Whether the detector runs |
| `window` | `300s` | Rolling window length |
| `username_per_ip_threshold` | `20` | Distinct usernames per IP |
| `ip_per_username_threshold` | `20` | Distinct IPs per username |

A caller that receives a challenge MUST emit an `AbuseDetected` audit event with the IP and the username in its metadata, and MUST answer the client as the challenge-response table in A-16 says. The caller MUST NOT surface the challenge reason to the client. A solved CAPTCHA SHALL let one attempt continue; the detector SHALL keep counting, so its next challenge needs a new token. Setting a threshold to `usize::MAX` SHALL disable that dimension. When its lock is poisoned, the detector SHALL recover the lock and keep counting.

#### Scenario: Password spray from one address
- **WHEN** one source IP tries more than `username_per_ip_threshold` distinct usernames inside the window
- **THEN** the next attempt from that IP is challenged
- **AND** an `AbuseDetected` audit event records the IP and the username

#### Scenario: Distributed credential stuffing
- **WHEN** more than `ip_per_username_threshold` distinct IPs try one username inside the window
- **THEN** the next attempt against that username is challenged

#### Scenario: The reason stays private
- **WHEN** an attempt is challenged
- **THEN** the response does not reveal which dimension fired

#### Scenario: A challenged login is audited and challenged
- **WHEN** the detector challenges a login attempt
- **THEN** an `AbuseDetected` audit event with the IP, the username, `guard: "a3"` and the surface is written
- **AND** the caller gets the challenge response from the A-16 table instead of a bare generic refusal

#### Scenario: A sustained attack does not flood the audit log
- **WHEN** the detector challenges many attempts from one IP against one username inside one window
- **THEN** at most one `AbuseDetected` event is written for that IP, username and guard in that window

#### Scenario: A challenged magic-link request
- **WHEN** the detector challenges a `POST /v1/{realm}/auth/magic-link` request
- **THEN** the request gets the API challenge response, and no link is minted or sent
- **AND** an `AbuseDetected` audit event with `surface: "api"` is written

### Requirement: A-4 Outbound email volume shield
The server SHALL track the distinct outbound email recipients of each realm in a rolling window, and SHALL abandon a send that exceeds the realm's hard cap. Recipient addresses SHALL be held only as `SipHash-1-3` hashes; plaintext recipient addresses SHALL NOT be retained in memory. The check SHALL run before the send, and before the A-50 cross-realm check. The check SHALL run in the off-request-path send job, so a refused send costs the caller exactly what an allowed one does and the caller's response does not reveal it.

| Key (`security.outbound_volume_shield.*`) | Default | Meaning |
|-----|---------|---------|
| `enabled` | `false` | Whether the shield runs |
| `window` | `3600s` | Rolling window length |
| `email_soft_cap` | `1000` | Distinct recipients before `SoftCap` |
| `email_hard_cap` | `5000` | Distinct recipients before `HardCap` |

| Outcome | Required caller action |
|---------|------------------------|
| `Allow` | Proceed with the send |
| `SoftCap` | Emit an `AbuseDetected` audit event and an A-7 security webhook; the send MAY proceed |
| `HardCap` | MUST abandon the send silently, with the caller's response unchanged; emit an `AbuseDetected` audit event |

When its lock is poisoned, the shield SHALL recover the lock and keep counting.

#### Scenario: A realm pumps email to many recipients
- **WHEN** a realm sends to more than `email_hard_cap` distinct recipients inside the window
- **THEN** the next message to a new recipient is not sent, and the response to the request that triggered it is the same as for a sent message
- **AND** an `AbuseDetected` audit event is written

#### Scenario: A realm crosses the soft cap
- **WHEN** a realm exceeds `email_soft_cap` but not `email_hard_cap`
- **THEN** the send proceeds, and an audit event and a security webhook are emitted

#### Scenario: Regression — abandoned send is audited
- **WHEN** the shield abandons a send at `email_hard_cap`, or passes one at `email_soft_cap`
- **THEN** an `AbuseDetected` audit event is written
- **AND** at the soft cap, an A-7 security webhook is also emitted

### Requirement: A-5 Reserved slugs and post-delete cooldown
The server SHALL reject a realm name or an organization slug that matches an entry of `security.reserved_slugs`, and SHALL reject an organization slug that was deleted within the cooldown window with `HEARTH_SLUG_IN_COOLDOWN`. A realm of `hearth.yaml` whose name is in the cooldown SHALL be skipped with a log entry (see `rbac-admin-api`). The cooldown SHALL be 30 days (`security.slug_cooldown_days`, default `30`). Built-in URL-routing keywords SHALL always be reserved, whatever the list says. Expired cooldown entries SHALL be cleaned up automatically, with no operator action. The check SHALL fail closed: a match is always rejected.

#### Scenario: A reserved slug is requested
- **WHEN** an operator creates an organization with a slug listed in `security.reserved_slugs`
- **THEN** the create is rejected with `HEARTH_RESERVED_SLUG`

#### Scenario: A just-deleted slug is re-registered
- **WHEN** an organization is deleted and an organization with the same slug is created immediately after
- **THEN** the create is rejected with `HEARTH_SLUG_IN_COOLDOWN`

### Requirement: A-6 Bootstrap endpoint production guard
`POST /admin/bootstrap` and the `/dev/seed-*` routes SHALL be compiled only into a binary built with the `dev-endpoints` cargo feature. They SHALL be registered only when the server runs in dev mode (`--dev`), and SHALL answer only a loopback peer. Everywhere else the path SHALL answer `404`, so it cannot be fingerprinted. A `--dev` server built without the feature SHALL log that bootstrap is unavailable. There SHALL be no `hearth.yaml` key and no production override for this guard.

#### Scenario: Production server
- **WHEN** a server started without `--dev` receives `POST /admin/bootstrap`
- **THEN** it answers `404`

#### Scenario: Development server, loopback caller
- **WHEN** a `dev-endpoints` build started with `--dev` receives `POST /admin/bootstrap` from a loopback peer
- **THEN** the bootstrap runs and answers `200`

#### Scenario: Development server, remote caller
- **WHEN** the same server receives `POST /admin/bootstrap` from a non-loopback peer
- **THEN** it answers `404`

### Requirement: A-7 Security webhook channel
Operators SHALL be able to subscribe a webhook to the `security.*` event family, so security events fan out to a SIEM, a chat channel or a WAF without polling the audit log. Each matching audit event SHALL be signed with HMAC-SHA256 and POSTed to the endpoint with exponential-backoff retry. The `X-Hearth-Event` header SHALL carry the audit action's wire key (for example `login_failed`), not the dot-notation name; consumers SHOULD match on the wire key. The five event types SHALL appear in the admin UI webhook create and edit form under a **Security events** group.

| Event type | Audit action | Meaning |
|------------|--------------|---------|
| `security.login_failed` | `LoginFailed` | Credential verification failed |
| `security.account_locked` | `LoginLocked` | Account temporarily locked |
| `security.abuse_detected` | `AbuseDetected` | Abuse pattern detected by the A-3 detector |
| `security.password_compromised` | `PasswordCompromisedRejected` | Password rejected as known-compromised (HIBP) |
| `security.rate_limit_exceeded` | `IpLoginLimitExceeded` | Per-IP login rate limit hit |

#### Scenario: A failed login reaches a subscribed endpoint
- **WHEN** a webhook is subscribed to `security.login_failed` and a login fails
- **THEN** the endpoint receives a signed POST with `X-Hearth-Event: login_failed`

#### Scenario: The endpoint is down
- **WHEN** the endpoint fails a delivery
- **THEN** the delivery is retried with exponential backoff

#### Scenario: Regression — UI-created security subscription delivers
- **WHEN** an operator subscribes a webhook to `security.login_failed` in the admin UI form and a login then fails
- **THEN** the endpoint receives a signed POST with `X-Hearth-Event: login_failed`

### Requirement: A-8 Admin abuse dashboard
`GET /ui/admin/realms/{realm}/abuse` SHALL render a server-side security monitor with counters over a rolling 24-hour window, a table of the top 10 failing IPs and the 50 newest security events, newest first. Each counter SHALL count every event of its action in the window, up to 100,000; above that the page SHALL say "more than" with that number, and SHALL say that the IP table covers the first 100,000 events of each action. Events whose metadata carries an `"ip"` key SHALL be aggregated into the top-IP table. The page SHALL read the counted events in pages and SHALL NOT hold them all in memory. A query failure SHALL degrade to the counters read so far with status `200` and a message that the numbers are not complete, so an audit-engine outage never blocks operator access to the admin UI.

| Counter | Audit action |
|---------|--------------|
| Login failures | `LoginFailed` |
| Accounts locked | `LoginLocked` |
| Rate-limit hits | `IpLoginLimitExceeded` |
| Compromised-password rejections | `PasswordCompromisedRejected` |
| Abuse detections | `AbuseDetected` |

#### Scenario: An operator opens the page
- **WHEN** an operator opens the abuse page after a burst of failed logins
- **THEN** the login-failure counter and the top failing IPs reflect the last 24 hours

#### Scenario: A long attack
- **WHEN** the window holds 220 failed logins from one address and then 230 from another
- **THEN** the counter says 450, the second address is first in the table with 230, and the recent events are the newest ones, from the second address

#### Scenario: The audit query fails
- **WHEN** the audit query behind the page fails
- **THEN** the page answers `200` with zero counters and says that the audit log could not be read

### Requirement: A-9 Tenant CIDR allow and deny lists
Each realm SHALL be able to declare IPv4 and IPv6 CIDR `allow` and `deny` lists under `realms.<name>.security.cidr_policy`, and every public authentication request SHALL be checked against them. The check SHALL run before the request changes anything, on every sign-in, sign-up, e-mail verification, invitation, magic-link and password-recovery page, on every pending second-factor and required-action page, on every page of a sign-in through an outside provider before a user, a link or a ticket is touched, and on the passkey and magic-link sign-in API. A refused request SHALL get `403` and SHALL leave a `login_failed` audit event with the reason `network_policy` and the address. These events SHALL have a limit of their own, so that they never displace the record of a failed sign-in. The check SHALL use the address of the browser that signs in; the server of an app (code exchange, refresh, client credentials, token exchange), the admin API and SCIM SHALL NOT be checked by their own address.

Every use of a web session SHALL be checked: from a refused address the session SHALL end and the answer SHALL be `403`, or `login_required` for a silent authorization request, also a signed or a pushed one. The audit event SHALL name the session that ended, and a session that has already ended SHALL write no further event. An app or device session SHALL keep the address of the browser that approved it, and each refresh SHALL check that address against the current list; when the list refuses it, or a realm has a list and the session holds no address, the session SHALL end and the refresh SHALL fail with `invalid_grant`. Evaluation SHALL be deny first, then allow: a source IP that matches any `deny` entry SHALL be refused, even when it is also inside the `allow` list; otherwise a non-empty `allow` list SHALL refuse every IP it does not contain; otherwise the request SHALL be allowed. When both lists are empty the realm SHALL have no network restriction (fail-open), so a missing policy never locks operators out. In a realm with a list, a request whose client address cannot be read SHALL be refused; this includes a request from a trusted proxy that forwards no client address. The limit on sign-in attempts per address SHALL count such a request under the address of the connection, in every realm.

#### Scenario: A deny exception inside an allowed range
- **WHEN** a realm allows `10.0.0.0/8` and denies `10.1.2.3/32`, and a login arrives from `10.1.2.3`
- **THEN** the login is refused

#### Scenario: Strict allowlist
- **WHEN** a realm allows only `10.0.0.0/8` and a login arrives from `203.0.113.5`
- **THEN** the login is refused

#### Scenario: No policy
- **WHEN** a realm declares no `cidr_policy`
- **THEN** logins from every address proceed to authentication

#### Scenario: A mailed link is opened from a refused address
- **WHEN** a password-reset link is submitted from an address the realm refuses
- **THEN** the answer is `403`, the password is unchanged, and the link still works from an allowed address

#### Scenario: The address cannot be read
- **WHEN** a trusted proxy forwards an `X-Forwarded-For` value that is not an address, to a realm with a list
- **THEN** the request is refused, even when the list allows the proxy's own address

#### Scenario: The address cannot be read in a realm without a list
- **WHEN** a trusted proxy forwards an `X-Forwarded-For` value that is not an address, and wrong sign-ins follow each other
- **THEN** the limit per address stops them, counted for the proxy's address

#### Scenario: A signed-in user moves to a refused address
- **WHEN** a browser with a live session opens a page from an address the realm refuses
- **THEN** the answer is `403` and the session has ended

#### Scenario: The list becomes stricter
- **WHEN** an app refreshes its tokens after the list stopped allowing the browser that approved the sign-in
- **THEN** the refresh fails with `invalid_grant` and the session has ended, whatever the address of the app's server

#### Scenario: An outside sign-in comes back at a refused address
- **WHEN** an identity provider sends the browser back from an address the realm refuses
- **THEN** no user is created, no account is linked, and the answer is `403`

### Requirement: A-10 JWKS and discovery rate cap
The server SHALL cap requests per source IP to the key-discovery endpoints `GET /jwks`, `GET /certs`, `GET /.well-known/jwks.json`, `GET /.well-known/openid-configuration`, `GET /realms/{realm_name}/.well-known/jwks.json` and `GET /realms/{realm_name}/.well-known/openid-configuration`, and SHALL answer requests over the cap with `429 Too Many Requests` and `Retry-After: 1`. The cap SHALL be `security.jwks_rps_limit` requests per IP in a fixed one-second window, default `60`; `0` SHALL mean unlimited. A `--dev` server SHALL NOT apply the cap. The JWKS response SHALL carry `Cache-Control: max-age=3600, must-revalidate`.

#### Scenario: A client hammers JWKS
- **WHEN** one IP sends more than `security.jwks_rps_limit` JWKS requests in one second
- **THEN** the excess requests receive `429`

#### Scenario: Normal relying-party traffic
- **WHEN** an IP stays under the cap
- **THEN** every request receives the current key set

### Requirement: A-12 Adaptive lockout backoff
The server SHALL track consecutive lockouts per key and SHALL lengthen the lockout on each repeat offence. The offence counter SHALL reset to zero only after `offense_cooldown` (default 7 days) has passed since the end of the most recent lockout, so waiting out one lockout does not restore a clean slate. The schedule SHALL be configurable under `security.adaptive_backoff` (`durations`, `offense_cooldown`). `durations: []` SHALL disable adaptive backoff, leaving the flat per-account lockout active. The `POST /ui/device` guard SHALL key the backoff by realm and user, and SHALL lock a key after 5 wrong user codes.

| Offence | Lockout |
|:---:|---:|
| 1st | 1 minute |
| 2nd | 5 minutes |
| 3rd | 30 minutes |
| 4th and later | 24 hours |

#### Scenario: A repeat offender
- **WHEN** a key is locked out a second time inside the cooldown
- **THEN** the second lockout lasts 5 minutes

#### Scenario: A patient attacker
- **WHEN** a key waits exactly until its lockout ends and offends again
- **THEN** the next lockout is longer than the previous one

#### Scenario: The configured backoff schedule is used
- **WHEN** `security.adaptive_backoff.durations` is `["2m"]` and a key is locked out on `POST /ui/device`
- **THEN** the lockout lasts 2 minutes, not the compiled 1-minute default

### Requirement: A-13 WebAuthn attestation policy
Each realm SHALL be able to restrict WebAuthn registration with `realms.<name>.auth.webauthn_attestation.{allow_none,aaguid_allowlist,require_prf,require_large_blob}`, and the policy SHALL be enforced at registration time. `allow_none` SHALL default to `true`. A non-empty `aaguid_allowlist` SHALL accept only authenticators whose AAGUID it lists. `require_prf` and `require_large_blob` SHALL require the matching extension. An authenticator that fails an active control SHALL receive `403 Forbidden` with `attestation_policy_violation`, and no credential SHALL be stored. An absent policy SHALL accept every authenticator.

Where a realm sets `allow_none: false`, every registration SHALL ask the browser for `attestation: "direct"`; otherwise Hearth SHALL ask for `none`. Hearth SHALL accept the formats `none`, `packed` and `fido-u2f` and SHALL refuse every other one. With a certificate, the signature SHALL verify with the key of the leaf certificate, and an AAGUID in the certificate of a `packed` attestation SHALL be the AAGUID of the authenticator. A `fido-u2f` attestation SHALL have exactly one certificate and no AAGUID. Hearth does not check who issued the certificate, and the operator guide SHALL say so.

#### Scenario: AAGUID not in the allowlist
- **WHEN** a realm sets an `aaguid_allowlist` and an authenticator with an unlisted AAGUID registers
- **THEN** the registration is refused and no credential is stored

#### Scenario: `none` attestation refused
- **WHEN** a realm sets `allow_none: false` and an authenticator presents the `"none"` attestation format
- **THEN** the registration is refused

#### Scenario: Security key with a certificate
- **WHEN** a realm sets `allow_none: false`, and a user registers a security key that signs with the certificate of its maker
- **THEN** the passkey is registered

#### Scenario: Certificate of another model
- **WHEN** the certificate names another AAGUID than the authenticator
- **THEN** the registration is refused

#### Scenario: Signature by another key
- **WHEN** the signature does not verify with the leaf certificate
- **THEN** the registration is refused

#### Scenario: PRF is required when `require_prf` is set
- **WHEN** a realm sets `require_prf: true` and an authenticator reports the largeBlob extension but not PRF
- **THEN** the registration is refused and no credential is stored

### Requirement: A-14 Per-realm TTL hard caps
Configuration load SHALL refuse a realm whose `auth.token.password_reset_token_ttl` exceeds 1 hour, whose `auth.token.set_password_token_ttl` exceeds 7 days, or whose `auth.token.magic_link_ttl` exceeds 30 minutes, unless `auth.token.allow_unsafe_ttl: true` is also set. The keys SHALL apply per realm under `realms.<name>` and globally under `auth.token`.

#### Scenario: Unsafe reset TTL
- **WHEN** a realm sets `password_reset_token_ttl: 2h` without `allow_unsafe_ttl`
- **THEN** startup fails with a validation error naming the field

#### Scenario: Unsafe TTL accepted on opt-in
- **WHEN** the same realm also sets `allow_unsafe_ttl: true`
- **THEN** the configuration loads

#### Scenario: Unsafe set-password TTL
- **WHEN** a realm sets `set_password_token_ttl: 30d` without `allow_unsafe_ttl`
- **THEN** startup fails with a validation error naming the field

### Requirement: A-16 CAPTCHA-of-last-resort challenge
The server SHALL count failed authentications per IP and SHALL put an IP into a challenge state for `challenge_ttl_secs` once `challenge_threshold` failures occur inside `window_secs`. Only a solved CAPTCHA, or the end of `challenge_ttl_secs`, SHALL return the IP to `Allow`. A successful sign-in SHALL neither end the challenge state nor set the count back, and a failure in a later window SHALL NOT end it.

A challenge by A-3 or A-16 SHALL be answered as follows:

| CAPTCHA provider | Login page (UI) | API sign-in endpoint |
|---|---|---|
| Configured | The login page again, with the provider's widget at `<!-- captcha-widget-slot -->` | `403` with `error_code: "HEARTH_ABUSE_CHALLENGE_REQUIRED"` and no other detail |
| Not configured | The generic sign-in failure page, as for a wrong password | `429` with `error_code: "HEARTH_RATE_LIMITED"` and `Retry-After` |

- Without a provider, `Retry-After` SHALL be the seconds left until the guard's window ends, rounded up, and at least `1`.
- Neither response SHALL say which guard or which dimension fired.
- A UI caller whose IP is in the challenge state SHALL see the widget on the login page it loads.
- A challenged request MAY carry a CAPTCHA token: the provider's form field on the login form, or the optional `captcha_token` body field on a JSON endpoint. A token the provider verifies SHALL let that attempt continue and SHALL clear the IP's challenge state. A token that fails verification SHALL count as a failed attempt and SHALL get the challenge response again.
- Every challenge SHALL write an `AbuseDetected` audit event with metadata `ip`, `username` (when the endpoint has one), `guard` (`a3` or `a16`) and `surface` (`ui` or `api`). At most one event SHALL be written per guard, IP and username per window.
- The guards SHALL run before any credential work: before Argon2, before a passkey assertion is checked, and before a magic-link email is built. A failed passkey assertion SHALL count as a failed attempt. A magic-link request SHALL NOT count as one.

| Key (`security.captcha.*`) | Default | Meaning |
|-----|---------|---------|
| `provider` | none; required | CAPTCHA provider (`turnstile`); a `security.captcha` block without it does not parse |
| `challenge_threshold` | absent | Failures per window before a challenge; required to enable the store |
| `window_secs` | `60` | Window for counting failures |
| `challenge_ttl_secs` | `1800` | How long the challenge state lasts |

When `challenge_threshold` is absent the store SHALL be disabled and every check SHALL return `Allow` (fail-open).

#### Scenario: A hot IP keeps guessing
- **WHEN** an IP reaches `challenge_threshold` failed logins inside `window_secs`
- **THEN** its next API attempt receives `403` with `HEARTH_ABUSE_CHALLENGE_REQUIRED`
- **AND** its next UI attempt is shown the CAPTCHA widget

#### Scenario: A guess after the window
- **WHEN** an IP is in the challenge state, `window_secs` have passed and `challenge_ttl_secs` have not, and one more sign-in fails
- **THEN** the IP stays in the challenge state

#### Scenario: A sign-in with an account of one's own
- **WHEN** an IP has `challenge_threshold - 1` failures inside `window_secs`, signs in successfully with one account, and fails once more in that window
- **THEN** the IP is in the challenge state

#### Scenario: The challenge is solved
- **WHEN** the IP solves the CAPTCHA
- **THEN** its state returns to `Allow`

#### Scenario: A challenged caller is told to solve a challenge
- **WHEN** an IP in the challenge state makes an API sign-in attempt, and then loads the UI login page
- **THEN** the API attempt receives `403` with `HEARTH_ABUSE_CHALLENGE_REQUIRED`
- **AND** the login page carries the CAPTCHA widget at `<!-- captcha-widget-slot -->`

#### Scenario: A solved CAPTCHA lets the sign-in continue
- **WHEN** a challenged caller submits the login form, or a JSON sign-in request, with a token the provider verifies
- **THEN** the attempt continues to the credential check
- **AND** the IP's challenge state is cleared

#### Scenario: A wrong CAPTCHA token counts as a failure
- **WHEN** a challenged caller submits a token the provider rejects
- **THEN** the caller gets the challenge response again
- **AND** the attempt counts as a failed attempt for the IP

#### Scenario: Without a provider, the API answers with a timed lockout
- **WHEN** no CAPTCHA provider is configured and the detector challenges an API sign-in request
- **THEN** the response is `429` with `error_code: "HEARTH_RATE_LIMITED"`
- **AND** `Retry-After` is the whole seconds left in the detector's window, at least `1`

#### Scenario: Failed passkey sign-ins count
- **WHEN** an IP reaches `challenge_threshold` failed passkey assertions inside `window_secs`
- **THEN** its next passkey sign-in completion is challenged before the assertion is checked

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
| Background eviction sweep | Marks the session revoked in storage | `session_evicted` |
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

### Requirement: A-19 Email-change re-verification
The user email-change flow SHALL take effect only after the new address is verified with a separate token. An email change made by an operator or over SCIM SHALL take effect at once and SHALL set `email_verified = false`. A signed-in user SHALL be able to ask for a change on the account page, after proving their strongest sign-in method again. An account that has a SCIM `externalId` SHALL NOT change its address itself.

Initiating a change SHALL validate and normalise the new address, check uniqueness and the A-20 reservation, generate a 32-byte cryptographically random token, store only `SHA-256(token)`, and emit an `EmailChangeInitiated` audit event; the caller delivers the token to the new address. Confirming SHALL enforce a 24-hour expiry and single use, swap the email indexes atomically, set `email_verified = true`, revoke all of the user's sessions, and emit an `EmailChangeConfirmed` audit event. `EmailChangeConfirmed` SHALL use failure policy `FailOperation`; the other audit writes SHALL use `LogOnly`. A token SHALL be invalid after the access of the user was ended (A-42), also when that happens while the sign-in method is proved again or during the confirmation. In a realm with the registration policy `domain_restricted`, a user SHALL only change to an address of an allowed domain, checked when the change is asked for and when it is confirmed; a change by an operator or over SCIM is not checked.

The page of the link SHALL change the address only in a browser that is signed in to the account that asked. In any other browser it SHALL ask for a sign-in to that account, and SHALL NOT say which account it is. After the sign-in it SHALL name the account and the new address.

The link SHALL go to the normalised address. The account page SHALL answer the same text, do the same writes, and SHALL send the same message to the current address, whether or not the new address is available. The current address SHALL get a message when a change is asked for and when it has taken effect. A user SHALL be able to ask at most 3 times per hour, and a new address SHALL get at most 3 links per hour.

| Error | Condition |
|-------|-----------|
| `EmailChangeTokenInvalid` (`HEARTH_EMAIL_CHANGE_TOKEN_INVALID`) | Token not found, expired, already consumed, or older than the last end of the user's access |
| `DuplicateEmail` | New address already registered |
| `EmailReserved` | New address is under the A-20 cooldown |

#### Scenario: The change is confirmed
- **WHEN** a user confirms an email change with a valid token inside 24 hours
- **THEN** the new address is active and verified, and all of the user's sessions are revoked

#### Scenario: The token is replayed
- **WHEN** the same confirmation token is used a second time
- **THEN** the request fails with `HEARTH_EMAIL_CHANGE_TOKEN_INVALID`

#### Scenario: The sessions are ended before the link is opened
- **WHEN** a change was asked for, all sessions of the user are ended, and the link is opened afterwards
- **THEN** the address stays as it was

#### Scenario: The sessions are ended while the user proves the sign-in method
- **WHEN** a user asks for a change, and all sessions of the user are ended while the password is checked
- **THEN** no link of this request changes the address

#### Scenario: The realm allows only some domains
- **WHEN** the policy is `domain_restricted` and the new address has another domain, or its domain is removed from the list before the link is confirmed
- **THEN** the address stays as it was

#### Scenario: Somebody else opens the link
- **WHEN** the link is opened in a browser without a session of the account that asked
- **THEN** the page asks for a sign-in, does not name the account, and the address stays as it was

#### Scenario: The new address belongs to another account
- **WHEN** a user asks to change to an address that another account uses
- **THEN** the page shows the same text as for a free address, the current address gets the same message, and the other account's address gets none

#### Scenario: A user asks again and again
- **WHEN** a user asks for a fourth change within an hour
- **THEN** the page answers `429` and no message is sent

#### Scenario: A directory manages the account
- **WHEN** the account has a SCIM `externalId`
- **THEN** the page offers no change, and an open link does not change the address

### Requirement: A-20 Deleted-account email reservation
Deleting a user SHALL reserve the user's normalised email address in that realm for 90 days. Changing the address of a user, by the user, an operator or SCIM, SHALL reserve the old address for 90 days with the ID of that user. Deleting the user SHALL start the 90 days again for the former addresses that are still reserved for the user.

Creating a user and changing an address SHALL refuse a reserved address with `EmailReserved`, whose wire code SHALL be `HEARTH_DUPLICATE_EMAIL`, the same as `DuplicateEmail`, so a caller cannot tell "address in use" from "address reserved". There are four exceptions. The user whose ID the reservation holds SHALL be able to take the address back. A create with the SCIM provisioning token of the realm SHALL NOT be refused because of a reservation, because the directory decides who has the address. Accepting an invitation SHALL NOT be refused because of the reservation of a deleted account; it SHALL be refused while a living user holds the reservation as a former address, also when the 90 days are over. A self-registration without an invitation for a reserved address, and a change that a user asks for on the account page, SHALL change nothing and SHALL answer as for a free address.

An expired reservation SHALL be removed when the address is taken, and the operation SHALL proceed. The background cleanup SHALL delete an expired reservation without the ID of a user; one with an ID SHALL stay while that user exists. Re-registration after the cooldown SHALL create a wholly new identity with a new `UserId`; no membership, invitation, session or credential SHALL be inherited from the deleted account.

A start SHALL NOT create a user of `seed_users` while an existing user holds the reservation of that address, also when the 90 days are over. It SHALL log this once per start.

#### Scenario: Re-registration inside the cooldown
- **WHEN** an account is deleted and the same address registers itself 10 days later
- **THEN** the answer is the one for a free address, and no account is created

#### Scenario: An administrator creates the user inside the cooldown
- **WHEN** an account is deleted and an administrator creates a user with the same address 10 days later
- **THEN** the request fails with `HEARTH_DUPLICATE_EMAIL`

#### Scenario: A directory creates a user again
- **WHEN** a client with the realm's SCIM provisioning token deletes a user and then creates a user with the same address
- **THEN** the create succeeds with a new `UserId`
- **AND** nothing of the deleted account is inherited

#### Scenario: A deleted person is invited again
- **WHEN** an account is deleted, an administrator invites the same address 10 days later, and the person accepts
- **THEN** a new user with a new `UserId` is a member, and nothing of the deleted account is inherited

#### Scenario: The invited address was left by a living user
- **WHEN** a user changed the address, and somebody accepts an invitation to the old address
- **THEN** the server refuses

#### Scenario: Re-registration after the cooldown
- **WHEN** the same address registers 91 days later
- **THEN** a new user with a new `UserId` and no inherited memberships is created

#### Scenario: The cleanup runs after the cooldown
- **WHEN** the cleanup runs 91 days after an account was deleted, also on an almost full disk
- **THEN** no row holds the address of that account

#### Scenario: Reserved and in-use emails answer the same body
- **WHEN** one user create hits a reserved address and another hits an address in use
- **THEN** both responses have the same status and a byte-identical body

#### Scenario: The old address after a change
- **WHEN** a user changed the address, and another account asks for the old address within 90 days
- **THEN** it is refused, and the user who had it can change back to it

#### Scenario: A user of the file changed the address
- **WHEN** a user that `seed_users` created has changed the address, and the server starts again
- **THEN** no second account is created

### Requirement: A-21 JSON parse-bomb guard
Every `POST`, `PUT` and `PATCH` request with a `Content-Type` starting with `application/json` SHALL have its body scanned before any handler logic runs, and SHALL be rejected with HTTP `400 Bad Request` when its nesting depth exceeds `MAX_JSON_DEPTH` (128) or any array holds `MAX_JSON_ARRAY_LEN` (65 536) or more items. JSON bodies SHALL already be capped at 1 MiB (`DefaultBodyLimit`) before the scan. The scan SHALL be linear in the body size and SHALL NOT deserialize the body. Other content types and the `GET`, `HEAD`, `DELETE` and `OPTIONS` methods SHALL bypass the guard. The guard SHALL fail closed.

#### Scenario: Deeply nested JSON
- **WHEN** a JSON body nests deeper than 128 levels
- **THEN** the response is `400` and the error body names `depth`

#### Scenario: Nesting at the limit
- **WHEN** a JSON body nests exactly 128 levels
- **THEN** the guard passes it to the handler

#### Scenario: A huge flat array
- **WHEN** a JSON array holds 65 536 elements
- **THEN** the response is `400` and the error body names `array`

#### Scenario: Requests the guard ignores
- **WHEN** a `GET` request or a non-JSON body arrives
- **THEN** the guard does not inspect it

### Requirement: A-22 No inbound decompression
The server SHALL NOT decompress inbound request bodies: a body with `Content-Encoding: gzip` SHALL reach the handler as opaque bytes, so a decompression bomb cannot expand in-process. If inbound decompression is ever introduced, the decoded size SHALL be capped at 4 × the body limit and the stream SHALL be aborted on overrun.

#### Scenario: A gzip bomb is posted
- **WHEN** a client posts a gzip-encoded body that would expand to gigabytes
- **THEN** the server does not expand it

### Requirement: A-23 Pagination hard cap
Every offset-paginated list request SHALL have its page size clamped to [1, 200] (`MAX_PAGE_LIMIT`). The agent list SHALL refuse a page size above `MAX_PAGE_SIZE` (1 000) with an invalid-input error, before any storage scan. A SCIM list request SHALL answer at most 200 users or groups, whatever `count` it asks for. A SCIM filter that has to read every user or every group SHALL answer `400` with `scimType` `tooMany` in a realm with more than 10 000 of them (`SCIM_FILTER_SCAN_LIMIT`).

#### Scenario: An oversized page is requested
- **WHEN** a caller asks a paginated list for 10 000 items in one page
- **THEN** at most 200 items are returned

#### Scenario: An oversized agent page
- **WHEN** a caller asks the agent list for 1 001 items in one page
- **THEN** the request is refused with an invalid-input error and no storage scan runs

### Requirement: A-24 Per-realm resource quotas
Each realm SHALL be able to cap its resources under `realms.<name>.quotas`; every limit SHALL default to unlimited. A create that would exceed a count-based limit SHALL be rejected with `HEARTH_QUOTA_EXCEEDED` (HTTP `429`) once `current >= limit`.

| Key | Resource | Enforcement |
|-----|----------|-------------|
| `max_users` | User records in the realm | On create, fail-closed |
| `max_orgs` | Organizations in the realm | On create, fail-closed |
| `max_clients` | Registered OAuth/OIDC clients | On create, fail-closed |
| `max_sessions` | Active sessions across all users | On create, fail-closed |
| `max_audit_rows` | Audit rows | Daily background pruner |
| `max_disk_bytes` | Disk usage | Sampled daily; warning only |

Count-based quotas SHALL be checked on every create by scanning the relevant storage prefix, and a scan error SHALL count as `current = limit`, so the create is rejected rather than bypassing the quota. `max_disk_bytes` SHALL be checked once per day by the background pruner and SHALL emit a warning but SHALL NOT block writes (fail-open); operators SHOULD pair it with OS-level disk quotas or alerting. `max_audit_rows` SHALL be enforced by the daily pruner after the `retention_days` sweep.

#### Scenario: The user quota is full
- **WHEN** a realm with `max_users: 10000` holds 10 000 users and another user is created
- **THEN** the create fails with `429` and `HEARTH_QUOTA_EXCEEDED`

#### Scenario: The storage scan fails
- **WHEN** the quota count cannot be read
- **THEN** the create is rejected

#### Scenario: Regression — documented quota block loads
- **WHEN** `hearth.yaml` sets `realms.<name>.quotas.max_users: 10` and an eleventh user is created
- **THEN** the server starts
- **AND** the eleventh create fails with `429` and `HEARTH_QUOTA_EXCEEDED`

#### Scenario: Regression — audit row quota is enforced
- **WHEN** a realm sets `max_audit_rows: 1000` and holds 1 500 audit events at the daily prune
- **THEN** the oldest 500 events are deleted

### Requirement: A-25 Audit auto-retention and row backstop
The daily audit pruner SHALL delete events older than the realm's `retention_days`, and SHALL then, when the realm holds more events than its row limit, delete the oldest events over the limit. The pruner SHALL log at `info` the realm, the number deleted and the limit when it trims rows. The settings SHALL come from `hearth.yaml`: `realms.<name>.audit.retention_days`, `security.system_realm_audit_retention_days` for the system realm, and `realms.<name>.quotas.max_audit_rows` as the row limit. `retention_days = 0` SHALL disable time-based pruning, and a realm without `max_audit_rows` SHALL have no row backstop; both MAY be active together. Pruning breaks the hash chain for the removed window, so integrity verification SHOULD be run only against the retained window after a prune.

#### Scenario: An event storm overruns the backstop
- **WHEN** a realm with `max_audit_rows: 500000` holds 600 000 audit events at the daily prune
- **THEN** the oldest 100 000 events are deleted

#### Scenario: The backstop is off
- **WHEN** the realm sets no `max_audit_rows`
- **THEN** no row-count pruning happens

### Requirement: A-26 Metrics authentication and Server header suppression
When `metrics.bearer_token` is set, the `/metrics` endpoint SHALL require `Authorization: Bearer <token>`, compared in constant time, and SHALL answer a missing or wrong token with `401` and `WWW-Authenticate: Bearer`. When `metrics.bearer_token` is absent (the default) the endpoint SHALL be unauthenticated; operators who need authentication MUST set the field, and SHOULD otherwise firewall the endpoint or bind it to loopback. `metrics.enabled` SHALL default to `false`; while it is `false` the endpoint SHALL answer `404`, and `true` SHALL enable it. A middleware SHALL remove the `Server:` response header from every response, with no opt-out.

| Request (endpoint enabled) | `metrics.bearer_token` | Result |
|---------|------------------------|--------|
| No header | set | `401` + `WWW-Authenticate: Bearer` |
| Wrong token | set | `401` + `WWW-Authenticate: Bearer` |
| Correct token | set | `200` with the metrics body |
| Any | absent | `200` |

#### Scenario: Scrape without the token
- **WHEN** `metrics.bearer_token` is set and a scrape sends no `Authorization` header
- **THEN** the response is `401` with `WWW-Authenticate: Bearer`

#### Scenario: Fingerprinting
- **WHEN** an unauthenticated client requests any route
- **THEN** the response carries no `Server:` header

### Requirement: A-27 Tracing PII and token redaction
Every tracing field that can carry a credential or PII MUST be wrapped in the `Redact` wrapper at the macro call site, and both the `Display` and the `Debug` output of the wrapper SHALL be the literal `[REDACTED]`, so the value never reaches a log record, a span exporter or a SIEM. The fields below SHALL always be redacted.

| Field | Risk |
|-------|------|
| `reset_url` | One-shot password-reset token in the URL |
| `magic_link_url` | One-shot magic-link token in the URL |
| `password` | Plaintext credential |
| `token` | Opaque bearer token |
| `cookie` | Session cookie value |
| Raw email address | PII under GDPR / CCPA |

#### Scenario: A reset URL is logged without a mail transport
- **WHEN** no email transport is configured and the server logs a password-reset URL
- **THEN** the log record shows `[REDACTED]` in place of the URL

### Requirement: A-28 Atomic slug and invitation acquisition
Reserving an organization slug and accepting an invitation SHALL be atomic check-then-write operations, so two concurrent requests cannot both win the same slug and one invitation cannot be accepted twice. The primary record and the slug index SHALL be written in one WAL record. Invitation acceptance SHALL re-check the pending status inside the same critical section. A concurrent role assignment of the same (subject, role, scope) SHALL be idempotent. The loser of a slug race SHALL receive `409` with `HEARTH_ORG_DUPLICATE_SLUG`. A second acceptance of one invitation SHALL receive `400` with `HEARTH_INVITATION_INVALID`.

#### Scenario: Two requests race for one slug
- **WHEN** two requests create organizations with the same slug at the same time
- **THEN** exactly one succeeds and the other receives `409` with `HEARTH_ORG_DUPLICATE_SLUG`

#### Scenario: An invitation is double-spent
- **WHEN** two requests accept the same invitation at the same time
- **THEN** exactly one acceptance succeeds and the other receives `400` with `HEARTH_INVITATION_INVALID`

### Requirement: A-29 Federation hardening
Federated login SHALL defend against IdP mix-up, unverified-email account takeover and SAML signature wrapping.

- **Issuer parameter (RFC 9207 §2).** When the authorization server includes an `iss` parameter on the callback, in the query or in a posted form, the server SHALL compare it with the connector's configured `issuer` before exchanging the code. A mismatch SHALL end the sign-in: the browser SHALL return to the login page with the error `federation_failed`, and the audit log SHALL hold a `login_failed` with the reason `rejected`. An absent `iss` SHALL be allowed.
- **One callback address per connector (RFC 9700 §4.4.2).** The `redirect_uri` sent upstream SHALL be `/ui/realms/{realm}/federation/callback/{provider key}`. The callback SHALL compare the provider key in its path with the connector that the stored state names, before exchanging the code. A mismatch SHALL end the sign-in in the same way. There SHALL be no callback address without a provider key.
- **Audience pinning.** An upstream ID token SHALL be accepted only when its `aud` contains the connector's client ID.
- **Unverified email.** Email-based account linking, in both `LinkMode::Auto` and `LinkMode::Confirm`, SHALL happen only when the upstream asserts `email_verified = true` and a non-empty email. Otherwise the flow SHALL never link to an existing account. It SHALL create a new account only when the address is free, or the provider sent none (the account then gets one of its own), and the registration rules admit the person (see "The registration policy covers external sign-in").
- **SAML signature wrapping.** The `<ds:Reference URI>` inside `<ds:SignedInfo>` SHALL equal `#<ID>` of the located element, and the SHA-256 digest of the exc-C14N canonicalized element SHALL equal `<ds:DigestValue>`. Any discrepancy SHALL fail with one signature error that does not reveal which check failed.
- **SAML parse cap on the signature path.** Locating the signed element SHALL enforce the same `MAX_SAML_XML_EVENTS` (10 000) cap as response parsing.

| `LinkMode` | Address verified by the provider | Not verified |
|------------|----------------------------------|--------------|
| `Disabled` | New account, with an address of its own when the address is taken; no link | New account when the address is free; no link |
| `Confirm` | The user confirms. An account that was never active and never verified is linked without a question, and its address is proved by mail | The same |
| `Auto` | Linked without a question. For an account with administrative rights the user confirms, except one that was never active and never verified: it is linked as under `Confirm` | The same |

The verified address of a disabled account SHALL be refused in every mode.

#### Scenario: IdP mix-up
- **WHEN** a callback carries an `iss` that differs from the connector's issuer
- **THEN** the browser returns to the login page with the error `federation_failed`, and the code is not exchanged

#### Scenario: Unverified email matches a local account
- **WHEN** an upstream IdP asserts `email_verified: false` with the email of an existing local user, under `LinkMode::Auto`
- **THEN** no account is created or linked, and the answer is the page that a free address gets

#### Scenario: Wrong reference URI
- **WHEN** a SAML signature's reference URI names a different element than the one located
- **THEN** the response is rejected with a generic signature error

#### Scenario: An answer at another connector's address
- **WHEN** a callback arrives at the address of one connector with a `state` that was issued for another
- **THEN** the login fails, and the code is sent to no token endpoint

### Requirement: A-30 Backup and export hardening
Every data-export endpoint (`POST /admin/backup`, `GET /admin/users/export`, `GET /ui/admin/realms/{realm}/audit/export`, the user export of the admin console) and `POST /admin/backup/restore` SHALL require the caller's token, or the account of a console session, to carry `hearth.export` in addition to an admin permission (`hearth.admin`, or the sub-admin permission the endpoint accepts). A missing permission SHALL answer `403 Forbidden`. A backup token is the exception for `POST /admin/backup` (see "Backup-only token").

- **Restore and system-wide backup.** Every backup restore, and every backup export by a system-realm caller, SHALL require `hearth.admin` itself; a sub-admin holding `hearth.export` SHALL receive `403`.
- **Seeding.** `hearth.export` SHALL be seeded in every realm and included in the `realm.admin` role by default.
- **Rate limit.** Exports SHALL be limited to 10 per user per hour (`security.backup.export_rate_limit`), counted per user or per backup token and not per IP, for the REST API and the admin console together. Over the limit the response SHALL be `429 Too Many Requests`. The checks of the caller's permissions SHALL run first, so a caller without them sees `403`, never `429`, and spends no quota. A `POST /admin/backup` that names a realm that the caller may not export SHALL answer `403` and SHALL spend no quota.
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

#### Scenario: A backup of a realm that is not the caller's
- **WHEN** an administrator of one realm calls `POST /admin/backup` with the name of another realm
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

### Requirement: A-31 Federation JWT leeway
The clock-skew leeway applied to an upstream OIDC ID token's `exp` and `nbf` SHALL be configurable per identity provider as `realms.<name>.federation.providers.<name>.leeway_seconds`, SHALL default to 60 seconds, and SHALL be capped at 300 seconds: a larger configured value SHALL be clamped to 300.

#### Scenario: Default leeway
- **WHEN** an upstream ID token expired 61 seconds ago and the connector sets no leeway
- **THEN** the token is rejected

#### Scenario: Wider leeway for a drifting IdP
- **WHEN** a connector sets `leeway_seconds: 120` and the token expired 120 seconds ago
- **THEN** the token is accepted

#### Scenario: Leeway above the ceiling
- **WHEN** a connector sets `leeway_seconds: 600` and the token expired 301 seconds ago
- **THEN** the token is rejected, because the effective leeway is 300 seconds

### Requirement: A-32 Trusted proxy validation
Startup SHALL refuse a `server.trusted_proxies` entry that does not parse, that is the unspecified address or a catch-all (`0.0.0.0`, `::`, `0.0.0.0/0`, `::/0`), that has host bits set in a range, or that is an IPv4 range broader than `/8` or an IPv6 range broader than `/16`. Startup SHALL also refuse a loopback entry when the server binds a public listener. A single public address or a narrower public range SHALL be accepted.

#### Scenario: A catch-all proxy entry
- **WHEN** `server.trusted_proxies` contains `0.0.0.0/0`
- **THEN** the server refuses to start and names the entry

#### Scenario: A range that is too broad
- **WHEN** `server.trusted_proxies` contains `64.0.0.0/4`
- **THEN** the server refuses to start and names the entry

#### Scenario: Loopback proxy on a public bind
- **WHEN** the server binds `0.0.0.0` and `server.trusted_proxies` lists `127.0.0.1`
- **THEN** configuration validation reports the entry

### Requirement: A-33 Bounded realm-delete cascade
Deleting a realm SHALL first mark the realm `DeletingInProgress` in storage and in the hot-path status cache, so new authentication operations are blocked at once. The cascade SHALL run in chunks of `cascade_chunk_size` keys (default 200). When the realm holds more than `cascade_background_threshold` items (default 1000), the cascade SHALL run as a background task and the HTTP response SHALL return immediately. The admin dashboard SHALL show the realm in a "Deleting" state while the cascade runs. Both settings SHALL be engine-level defaults, not per-realm keys. A crash SHALL leave the realm `DeletingInProgress`.

#### Scenario: A large realm is deleted
- **WHEN** an operator deletes a realm holding 50 000 items
- **THEN** the delete request returns immediately, the realm shows "Deleting", and authentication against it is refused

### Requirement: A-34 Consent page framing and ticket realm binding
`/oauth/consent` SHALL be served with `frame-ancestors 'none'`. A consent ticket SHALL carry the `realm_id` it was issued in, and SHALL be rejected when presented in a different realm.

#### Scenario: Cross-realm consent ticket
- **WHEN** a consent ticket issued in realm A is submitted from a session in realm B
- **THEN** the consent is refused

#### Scenario: Clickjacking
- **WHEN** a third-party page tries to frame `/oauth/consent`
- **THEN** the browser refuses because of `frame-ancestors 'none'`

### Requirement: A-35 SCIM and SAML payload caps
A SCIM PATCH for a user or a group SHALL be rejected with HTTP `413 Payload Too Large` when `Operations` holds more than `MAX_SCIM_OPERATIONS` (1 000) entries, before any patch logic runs. SAML response parsing SHALL stop with a parse error after `MAX_SAML_XML_EVENTS` (10 000) XML events, and SHALL NOT expand entities. Both caps SHALL fail closed.

#### Scenario: A PATCH with too many operations
- **WHEN** a SCIM client sends a PATCH with 1 001 operations
- **THEN** the response is `413` and nothing is changed

#### Scenario: An element flood
- **WHEN** an Assertion Consumer Service receives a response with 50 000 elements and no DTD
- **THEN** parsing stops and the response is rejected

#### Scenario: Regression — SAML cap carries its own id
- **WHEN** the code documents which guard `MAX_SAML_XML_EVENTS` implements
- **THEN** it names A-35, not the id of another guard

### Requirement: A-36 Agent-auth partial-implementation guardrail
The server SHALL refuse to start, with an explicit error, when configuration enables an agent-auth feature that the build does not fully implement.

#### Scenario: An unimplemented agent-auth feature is enabled
- **WHEN** `hearth.yaml` enables an agent-auth capability that the build does not implement
- **THEN** startup fails with an error naming the capability

### Requirement: A-37 Silent-authentication probe limit
Every `prompt=none` authorization request for an authenticated subject SHALL increment a per-(realm, subject) counter. The window SHALL be 1 hour and the cap 50 probes; the counter SHALL be WAL-persisted. Probes 1 to 50 SHALL proceed normally. From probe 51 the server SHALL answer `error=login_required` (OIDC Core §3.1.2.6). Every probe, whatever its outcome, SHALL emit an `OidcSilentAuthProbed` audit event with `user_id`, `client_id`, `outcome` and `probe_count`. The window SHALL start at the first probe, and the counter SHALL reset to zero when the window expires. Counters SHALL NOT be shared across realms. The audit write SHALL be `LogOnly`, and a failed counter write SHALL NOT block the flow (fail-open).

#### Scenario: A session-existence oracle
- **WHEN** a client sends a 51st `prompt=none` request for one subject inside one hour
- **THEN** the response is `error=login_required`, whatever the subject's session state

#### Scenario: The window resets
- **WHEN** an hour passes after the first probe
- **THEN** the next probe starts a new window and proceeds normally

### Requirement: A-38 Delegation-chain depth cap
Token validation SHALL reject a token whose RFC 8693 `act` delegation chain is deeper than the configured ceiling `security.max_act_chain_depth` with an invalid-token error (fail-closed). The ceiling SHALL default to `3`. Config load SHALL refuse a value outside `1`–`32`. The upper bound of `32` is a token-size bound, not a security policy: it keeps a delegated token below common 8 KB request-header limits. Depth SHALL count the outer actor as 1 and each nested `act` as one more, and the traversal SHALL be iterative and stop once the ceiling is passed.

With the default ceiling:

| `act` claim | Depth | Result |
|-------------|-------|--------|
| `{ "sub": "x" }` | 1 | accepted |
| `{ "sub": "x", "act": { "sub": "y" } }` | 2 | accepted |
| Three-level chain | 3 | accepted |
| Four-level chain | 4 | rejected |

#### Scenario: An over-deep chain
- **WHEN** the ceiling is the default and a token carries a four-level `act` chain
- **THEN** validation fails with an invalid-token error

#### Scenario: The default delegation chain depth ceiling is 3
- **WHEN** `security.max_act_chain_depth` is not set and an inbound token carries a four-level `act` chain
- **THEN** validation fails with an invalid-token error

#### Scenario: An operator raises the ceiling
- **WHEN** `security.max_act_chain_depth` is `6` and a token carries a five-level `act` chain
- **THEN** the chain depth does not fail validation

#### Scenario: A ceiling out of range
- **WHEN** `security.max_act_chain_depth` is `0` or `33`
- **THEN** config load fails and names the key

#### Scenario: A very deep chain stops early
- **WHEN** a token carries an `act` chain far deeper than the ceiling
- **THEN** validation stops reading the chain once the ceiling is passed and fails with an invalid-token error

### Requirement: A-39 HTTP/2 rapid-reset defense
The HTTP/2 server SHALL cap concurrent streams per connection and SHALL bound the pending `RST_STREAM` budget per connection, dropping the connection on overrun (CVE-2023-44487). The caps SHALL be configured under `security.http2.*`: `max_concurrent_streams` (default 100) and `max_pending_reset_streams` (default 10).

#### Scenario: Rapid reset
- **WHEN** a client opens and resets streams faster than the reset budget allows
- **THEN** the server closes the connection

### Requirement: A-40 Host allowlist and cross-origin isolation
The server SHALL reject a request whose `Host` header is not in `security.allowed_hosts` with `400 Bad Request`. When `security.allowed_hosts` is not set, the list SHALL default to the host of `oidc.issuer`; under `--dev` a loopback `Host` SHALL also be admitted. The comparison SHALL ignore the port. The liveness and readiness probes (`/healthz`, `/readyz`) SHALL be exempt from the check; every other route, including `/health` and `/metrics`, SHALL NOT be exempt. UI responses SHALL carry `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, and a `Permissions-Policy` that denies sensors and payment by default. A page that shows a logo from a configured remote address SHALL carry `Cross-Origin-Embedder-Policy: credentialless` instead, and its `img-src` SHALL admit exactly the origin of that address.

#### Scenario: DNS rebinding
- **WHEN** `security.allowed_hosts` is set and a request arrives with a `Host` outside it
- **THEN** the response is `400`

#### Scenario: UI security headers
- **WHEN** a browser loads a `/ui` page
- **THEN** the response carries COOP `same-origin`, COEP `require-corp` and a `Permissions-Policy` header

#### Scenario: A remote logo is configured
- **WHEN** `branding.logo_url` is `https://cdn.example.com/logo.svg` and a browser loads a `/ui` page
- **THEN** `img-src` is `'self' data: https://cdn.example.com`, and COEP is `credentialless`

#### Scenario: A client has a remote logo
- **WHEN** a client has a `client_logo_url` on another host
- **THEN** the consent page admits that origin in `img-src`, and a page that does not show the logo does not

#### Scenario: An unset host allowlist accepts only the issuer host
- **WHEN** `security.allowed_hosts` is not set, `oidc.issuer` is `https://hearth.example.com`, and a request arrives with `Host: evil.example`
- **THEN** the response is `400`
- **AND** a request with `Host: hearth.example.com:443` is admitted

#### Scenario: Probes skip the host check
- **WHEN** `security.allowed_hosts` is not set and a request for `/readyz` arrives with `Host: 10.0.0.7:8420`
- **THEN** the request is admitted
- **AND** the same request for `/metrics` is answered `400`

### Requirement: A-41 Session-id rotation on authentication
On a successful primary authentication, MFA step-up, federation link, password change or admin impersonation, the server SHALL destroy the current session record, mint a session with a fresh ID, and invalidate the old cookie.

#### Scenario: A pre-planted cookie
- **WHEN** an attacker plants a session cookie in a victim's browser and the victim then signs in
- **THEN** the planted session is revoked and does not survive the login

#### Scenario: Federation login rotates the session
- **WHEN** a browser holding a session cookie completes a federated login
- **THEN** the earlier session is revoked
- **AND** the browser receives a session with a new ID

### Requirement: A-42 Mass revocation on sensitive mutations
`change_password`, `set_password`, a password reset, an email change, MFA disablement, the removal of a passkey, and a user status other than active SHALL revoke all of the user's sessions and refresh-token families. A revocation that ends at least one session SHALL emit a `sessions_revoked` audit event and webhook.

The change and the end of the sessions SHALL be one write. Sign-ins that go on during the revocation SHALL NOT hold it off: after a few attempts, Hearth stores the change with the end of the sessions it knows of, and ends the sessions opened meanwhile in a second write. When that second write fails, the change stays stored, the request SHALL answer with an error, and a retry SHALL end the sessions that are left: the same change of the status again, ending all sessions, or the next successful change of the password. A session that is being created at that moment from an earlier proof SHALL NOT be stored. The revocation SHALL also end what was started before it and is not used yet: authorization codes, approved device codes, sign-in links, links that set a password, and sign-ins that wait for a second factor or a required action. Suspending a realm ends sign-in links, but SHALL NOT end a link that sets a password. Suspending a realm SHALL end all of its sessions; when a session cannot be ended, the request SHALL answer with an error.

#### Scenario: Password rotation after a phish
- **WHEN** a user changes their password while an attacker holds another session
- **THEN** the attacker's session and refresh tokens stop working

#### Scenario: A user is disabled again after an error
- **WHEN** disabling a user answered with an error and left a session open, and the administrator disables the user again
- **THEN** the user has no live session afterwards

#### Scenario: A non-sensitive profile edit
- **WHEN** a user changes only their display name
- **THEN** no session is revoked

#### Scenario: A sign-in is half finished when the password changes
- **WHEN** a sign-in has passed the password and waits for the second factor, and the password is changed
- **THEN** the second factor does not complete that sign-in

#### Scenario: All sessions end during a required action
- **WHEN** a user submits the last required action of a sign-in, and an administrator ends all sessions of the user at that moment
- **THEN** the user has no live session afterwards, and signs in again

#### Scenario: A password link from before the user was disabled
- **WHEN** a password reset link was sent to a user, and an administrator disables the user and enables the user again
- **THEN** the link does not set a password

#### Scenario: A user is disabled and enabled again
- **WHEN** a sign-in link was sent to a user, and an administrator disables the user and enables the user again
- **THEN** the link does not sign the user in

#### Scenario: A realm is suspended and resumed
- **WHEN** a sign-in link was sent to a user, and an administrator suspends the realm and resumes it
- **THEN** the link does not sign the user in

#### Scenario: A grant is redeemed while the user is disabled
- **WHEN** a device redeems its approval at the moment an administrator disables the user
- **THEN** the user has no live session afterwards

### Requirement: A-44 TLS 0-RTT off and mTLS CRL revocation
TLS 1.3 0-RTT early data SHALL be disabled. The server SHALL assert `max_early_data_size = 0` at startup and SHALL panic at boot if a library upgrade changes that default. There SHALL be no configuration knob to enable 0-RTT. `security.tls.crl_paths` SHALL accept a list of PEM-encoded CRL files. When it is set, every client certificate SHALL be checked against the union of the CRLs, a revoked certificate SHALL be rejected with a TLS handshake alert before any application data is exchanged, and the CRLs SHALL be reloaded on `SIGHUP` with the server certificate. A missing, unreadable or malformed CRL file SHALL make startup fail. A certificate absent from every CRL SHALL be treated as not revoked. An empty `crl_paths` (the default) SHALL perform no revocation check.

#### Scenario: A revoked admin client certificate
- **WHEN** `crl_paths` lists a CRL that revokes a client certificate and that client connects
- **THEN** the TLS handshake fails

#### Scenario: A broken CRL file
- **WHEN** a path in `crl_paths` does not exist
- **THEN** the server refuses to start

#### Scenario: SIGHUP reloads the CRLs
- **WHEN** an operator adds a client certificate to a CRL file listed in `crl_paths` and sends `SIGHUP`
- **THEN** the next TLS handshake with that certificate fails

### Requirement: A-45 Tenant-controlled HTML, CSS and SVG sanitization
All operator- or tenant-supplied content that reaches an unescaped render path SHALL pass through a sanitizer before reaching a template.

- **SVG (`logo_svg_inline`).** The sanitizer SHALL run upstream of every template render. It SHALL strip `<script>` and `<foreignObject>` with their subtrees, `<iframe>`, `<object>` and `<embed>`, every attribute starting with `on`, every `href` or `xlink:href` not starting with `#`, and every `style` attribute containing `expression(`, `javascript:`, `behavior:` or `-moz-binding`. It SHALL keep every other element and attribute, including `viewBox`, `fill`, `stroke`, `d`, `cx`, `cy`, `r`, `class`, `id` and CSS custom properties. Input that cannot be parsed SHALL yield the empty string (fail-closed).
- **CSS (`custom_css`).** Operator- and realm-level `custom_css` SHALL be sanitized before it is concatenated into the served theme CSS. The sanitizer SHALL drop, case-insensitively, every line containing `expression(`, `javascript:`, `behavior:`, `-moz-binding`, `url(data:`, `url(javascript:`, `-ms-filter` or `progid:`, and every `@import` rule. It SHALL keep every other declaration and at-rule, including `@media`, `@keyframes`, `:root {}` blocks and `--ht-*` custom properties, and SHALL return the rest of the file unchanged (fail-open per line).
- **HTML.** A future tenant-supplied HTML body field MUST pass an allowlist sanitizer before rendering. Disk template overrides (`email.templates_dir`) are operator-controlled and are not sanitized.

#### Scenario: A script in an SVG logo
- **WHEN** a logo SVG contains `<script>` and an `onload` attribute
- **THEN** the rendered email contains neither

#### Scenario: An unparseable SVG
- **WHEN** a logo SVG cannot be parsed
- **THEN** the logo renders as nothing

#### Scenario: A dangerous CSS line
- **WHEN** `custom_css` contains `@import url(https://evil.example/x.css);` and a harmless `:root { --ht-accent: red; }`
- **THEN** the served theme CSS keeps the `:root` block and drops the `@import`

#### Scenario: Render paths sanitize SVG and CSS
- **WHEN** a configured logo SVG contains `<script>`, and a configured `custom_css` contains an `@import` rule
- **THEN** the outgoing email contains no `<script>`
- **AND** the served theme CSS contains no `@import`

### Requirement: A-46 Argon2 pepper rotation
Each peppered credential SHALL record the `pepper_version` it was hashed with. The active pepper SHALL be configured as `security.password.pepper.version` and `security.password.pepper.key_hex`, and a superseded pepper MAY be kept valid during a grace window with `previous_version` and `previous_key_hex`. A credential hashed with the previous pepper SHALL verify during the grace window and SHALL be re-hashed with the active pepper on the next successful login. A credential whose pepper version is neither active nor previous SHALL fail verification. `hearth migrate rotate-pepper` SHALL report the credentials still pending rotation, which are rewritten lazily on the next successful login.

#### Scenario: Login during the grace window
- **WHEN** a user whose credential carries the previous pepper version signs in with the right password
- **THEN** the login succeeds and the credential is re-hashed with the active pepper

#### Scenario: The grace window is closed
- **WHEN** the previous pepper is removed from config and a credential still carries its version
- **THEN** verification fails

### Requirement: A-47 Unknown fields refused on request bodies
Every request-body shape of the admin and authentication APIs SHALL refuse unknown fields, unless a documented forward-compatibility exception is recorded for that shape. The OAuth 2.0 and OIDC protocol endpoints (token, pushed authorization, revocation, introspection, the browser authorization endpoint `GET /authorize` and its form `POST`, and device authorization) are the recorded exceptions: RFC 6749 §3.1 and §3.2 require the server to ignore an unrecognized parameter. Dynamic client registration is one too: it ignores client metadata that it does not know (RFC 7591 §2). The bearer-authenticated JSON `POST /authorize` is a Hearth API, not the RFC 6749 authorization endpoint, so it refuses unknown fields like the other authentication APIs.

#### Scenario: An extension field slips into an admin body
- **WHEN** an admin request body carries a field its shape does not declare
- **THEN** the request is refused rather than the field being silently dropped

#### Scenario: A client update refuses unknown fields
- **WHEN** a `PATCH /admin/applications/{id}` body carries a field its shape does not declare
- **THEN** the request is refused

#### Scenario: A protocol endpoint ignores an unknown parameter
- **WHEN** a token request carries a parameter the token endpoint does not define
- **THEN** the parameter is ignored and the request is processed

#### Scenario: Device authorization ignores an unknown parameter
- **WHEN** a device authorization request carries a parameter RFC 8628 does not define
- **THEN** the parameter is ignored and a device code is issued

### Requirement: A-48 Federation state bound to the browser
Starting a federated login SHALL bind the opaque `state` to the starting browser, and the callback SHALL refuse a `state` presented without that binding (fail-closed, no fallback). At start the server SHALL draw a random `state` token (256 bits; 128 bits for a SAML `RelayState`), compute `HMAC-SHA256(cookie_secret, "fed-state-bind|" || state_token)`, and set it in a `hearth_fed_bind` cookie (on a secure request `__Host-hearth_fed_bind`) with `HttpOnly; Path=/; Max-Age=600` and a `SameSite` value chosen by how the IdP returns. A connector whose answer arrives as a cross-site POST, that is Apple and every SAML connector, SHALL get `SameSite=None; Secure`, because a `Lax` cookie is not sent on a cross-site POST. Any other connector SHALL get `SameSite=Lax; Secure` on a secure request and `SameSite=Lax` otherwise, because its callback is a top-level cross-origin navigation. The cookie SHALL carry only the MAC tag, never the `state` value. The HMAC key SHALL be the server-wide 32-byte `cookie_secret`, and the `"fed-state-bind|"` prefix SHALL separate this MAC from every other cookie MAC. The callback SHALL compare the MAC in constant time, and a missing or wrong cookie SHALL redirect with `303` to the realm's login page with `error=federation_failed`. For SAML the `state` is the `RelayState`, and the ACS SHALL send a browser with a missing or wrong cookie to the same page, and SHALL answer a caller that does not accept `text/html` with `400` and `HEARTH_SAML_INVALID`. One case differs: a portal message for a connector with `portal_sign_in` starts a new sign-in (`saml-sp-profile`). A refused request SHALL NOT use up the stored login state. The upstream redirect SHALL complete within the 10-minute cookie lifetime.

#### Scenario: The callback arrives without the cookie
- **WHEN** a browser that did not start the flow calls the callback with a valid `state` and code
- **THEN** it is redirected to `/ui/realms/{realm}/login?error=federation_failed` and no session is created

#### Scenario: A cookie from another flow
- **WHEN** the callback carries a `hearth_fed_bind` cookie computed for a different `state`
- **THEN** the callback is refused

#### Scenario: A forged MAC
- **WHEN** the cookie carries a MAC computed with a different secret
- **THEN** the callback is refused

#### Scenario: A SAML response arrives from another browser
- **WHEN** a browser that did not start the flow posts a valid SAML response with its `RelayState` to the ACS
- **THEN** the browser goes to the realm's login page, and the ACS sets no cookie and creates no session
- **AND** the browser that started the flow can still complete it

### Requirement: A-50 Cross-realm email aggregation cap
The server SHALL count, across the whole cluster and in a rolling window, the distinct realms that send to each recipient, so an attacker who splits sends across many realms to stay under the A-4 per-realm budget is caught. The check SHALL run in addition to the A-4 check and after it; both SHALL pass before a send proceeds. Recipient addresses and realm IDs SHALL be held only as `SipHash-1-3` hashes. Callers MUST NOT surface `realm_count` to the sending realm or to any external client.

| Key (`security.cross_realm_aggregation_cap.*`) | Default | Meaning |
|-----|---------|---------|
| `enabled` | `false` | Whether the cap runs |
| `window` | `3600s` | Rolling window length |
| `alert_threshold` | `3` | Distinct realms before an operator alert |
| `email_realm_soft_cap` | `5` | Distinct realms before `SoftCap` |
| `email_realm_hard_cap` | `10` | Distinct realms before `HardCap` |

| Outcome | Fires at | Required caller action |
|---------|----------|------------------------|
| `MultiRealmAlert` | more than `alert_threshold` realms | Emit an `AbuseDetected` audit event and an A-7 webhook; the send MAY proceed |
| `SoftCap` | more than `email_realm_soft_cap` realms | The send proceeds; SHOULD emit the audit event and webhook |
| `HardCap` | more than `email_realm_hard_cap` realms | MUST abandon the send silently, with the caller's response unchanged; MUST emit the audit event and webhook |

The check SHALL run in the off-request-path send job, like the A-4 check. Setting every threshold to `usize::MAX` SHALL disable the cap. When its lock is poisoned, the cap SHALL recover the lock and keep counting.

#### Scenario: One victim, many realms
- **WHEN** eleven distinct realms send to `victim@example.com` inside the window, each under its own A-4 budget
- **THEN** the eleventh message is not sent, the response to the request that triggered it is unchanged, and an audit event and webhook are emitted

#### Scenario: The count stays private
- **WHEN** a send is refused by the cap
- **THEN** the response does not reveal how many realms targeted the recipient

#### Scenario: Regression — abandoned cross-realm send is audited
- **WHEN** the cap abandons a send at `email_realm_hard_cap`
- **THEN** an `AbuseDetected` audit event and an A-7 webhook are emitted

### Requirement: A-52 return_to redirect allowlist
In the federation and SAML flows, every `return_to` value, every URL embedded in `RelayState`, and `bag.return_to` MUST pass through the `validate_return_to` helper before it is used as a redirect target. The helper SHALL reject an empty value, a value containing a newline, a carriage return or a NUL, a scheme-relative value (`//evil`), a backslash-relative value (`\evil`), a `data:` or `javascript:` URL, and an absolute URL whose `scheme://host[:port]` is not listed in `security.allowed_return_to_origins`. Absolute paths (`/ui/…`) SHALL be accepted. The UI login flows SHALL use a stricter helper that accepts a `return_to` only when it is `/ui` or starts with `/ui/`, is not scheme-relative, and contains no newline or carriage return.

#### Scenario: Scheme-relative redirect
- **WHEN** a federation login starts with `return_to=//evil.com`
- **THEN** the value is discarded and the user is not redirected off-origin

#### Scenario: An allowed origin
- **WHEN** `security.allowed_return_to_origins` lists `https://app.example.com` and `return_to` is `https://app.example.com/home`
- **THEN** the redirect goes to that URL

#### Scenario: A UI login names a path outside the UI
- **WHEN** a UI login carries `return_to=/admin/users`
- **THEN** the value is discarded and the user lands on the default UI page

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

### Requirement: Baseline login, token and admin rate limits
The server SHALL limit failed logins per source IP in a sliding window, SHALL lock an account after consecutive failed logins, SHALL limit token-endpoint requests with `429` and `Retry-After`, and SHALL limit admin-API requests per admin user. The limits SHALL be configured under `security.rate_limiting`: `login_per_ip.max_attempts` (default 10) in `login_per_ip.window_seconds` (default 60); `login_per_account.max_failures` (default 5) with `login_per_account.lockout_seconds` (default 300); `token_per_minute` (default 200); `admin_per_minute` (default 100). Magic-link requests SHALL be limited per IP and per account, and SHALL answer `202` whether or not the address exists, also over the limit per account, and `429` over the limit per IP. Five wrong second-factor codes in a row SHALL lock the second factor for 5 minutes from the last guess. A JSON `429` of the per-IP login, token and admin limits SHALL carry a `limiter` field that names it (`login_ip`, `token`, `admin`); SCIM answers in its own error form.

#### Scenario: Sustained credential guessing
- **WHEN** one IP keeps submitting wrong passwords past `login_per_ip.max_attempts`
- **THEN** further attempts from that IP are refused before the password is checked

#### Scenario: Excessive magic-link requests
- **WHEN** a client keeps requesting magic links for the same email
- **THEN** further requests are throttled, and the response does not reveal whether the address exists

#### Scenario: Excessive admin requests
- **WHEN** one admin sends more than `admin_per_minute` admin-API requests in a minute
- **THEN** the excess requests receive `429` with `limiter` `admin`

### Requirement: Every abuse guard identifier has an adversarial test
CI SHALL extract every `A-<number>` identifier from this capability and SHALL fail when an identifier appears in no `tests/abuse_*.rs` file. Each test file SHALL reference the identifier in a test name or a comment. A new identifier SHALL take the next unused number, and its adversarial test SHALL land before or with the requirement. Setting `SKIP_ABUSE_COVERAGE_CHECK=1` SHALL bypass the gate, and the bypass SHALL be logged visibly in CI output.

#### Scenario: A guard without a test
- **WHEN** a requirement for a new guard is added and no `tests/abuse_*.rs` file cites its identifier
- **THEN** the CI gate fails and names the identifier

#### Scenario: The escape hatch
- **WHEN** `SKIP_ABUSE_COVERAGE_CHECK=1` is set
- **THEN** the gate passes and prints a visible warning

### Requirement: Realm and organization changes at the same moment keep both effects
A change of a realm or an organization SHALL apply to the record as it is at the moment of the write, on every node of a cluster. A change that started before a suspension or a deletion SHALL NOT undo it.

#### Scenario: A realm is suspended during a settings change
- **WHEN** a realm is suspended after a settings change has read the realm and before the change is stored
- **THEN** the realm has the new settings and stays suspended

#### Scenario: An organization is deleted during a change
- **WHEN** an organization is deleted while a change to it is under way
- **THEN** the change answers "not found" and the organization stays deleted

### Requirement: Nodes that apply the file at once apply the whole configuration
When several nodes apply `hearth.yaml` at the same moment, a node that finds a declared object already created by another node SHALL treat it as existing and continue. This covers realms, roles, groups, protected resources, seed users, applications and sign-in providers, and each of them SHALL exist once afterwards. Restoring an archived realm at the start SHALL NOT undo a suspension made in the meantime.

#### Scenario: Two nodes apply the same file
- **WHEN** two nodes apply the same file at the same moment, for example while the leader changes, with a realm that does not exist yet
- **THEN** the whole file is applied, and every declared object exists once

### Requirement: A realm name has one owner
Creating, importing or renaming a realm SHALL be refused as a duplicate when another realm has the name, also when both requests arrive at the same moment on different nodes. Deleting a realm SHALL free its name only if the name belongs to that realm.

#### Scenario: A rename to a name in use
- **WHEN** a realm is renamed to the name of another realm
- **THEN** the request is refused as a duplicate and both realms keep their names

### Requirement: The session limit holds for simultaneous sign-ins
When a realm caps concurrent sessions per user, Hearth SHALL decide the limit in the same write that stores the new session, on every node of a cluster.

#### Scenario: Two sign-ins for the last session
- **WHEN** a user has one session, the limit is two, and two sign-ins arrive at the same moment
- **THEN** under `reject_new` one is refused, and under `evict_oldest` two sessions remain

### Requirement: A user record and its email address change together
Hearth SHALL check a whole user update before it stores any part of it, and SHALL store the user record and its email address in one step. An update SHALL apply to the record as it is at the moment of the write, so that it never undoes another change to the same user. An email address SHALL belong to at most one user of a realm, for any number of requests at once and on every cluster node.

#### Scenario: One field of an email change is refused
- **WHEN** an update carries a new email address and a display name that is not valid
- **THEN** the update is refused
- **AND** the user is still found under the old address, and the corrected update succeeds

#### Scenario: A user is disabled during another update
- **WHEN** an administrator disables a user while another request changes the same user's name
- **THEN** the user is disabled and has the new name

#### Scenario: One address is registered twice at once
- **WHEN** two requests create a user with the same email address at the same moment
- **THEN** one user is created
- **AND** the other request answers `HEARTH_DUPLICATE_EMAIL`

#### Scenario: Two required actions are added at once
- **WHEN** two requests each add one required action to the same user at the same moment
- **THEN** the user has both actions

#### Scenario: An address in its hold period
- **WHEN** an administrator creates a user with, or moves a user to, the address of a user who was deleted less than 90 days ago
- **THEN** the request answers `HEARTH_DUPLICATE_EMAIL`

#### Scenario: An address change is repeated after its answer was lost
- **WHEN** an address change was stored but its answer was lost, and the same request is sent again
- **THEN** the user's sessions from before the change have ended

### Requirement: The registration policy covers external sign-in
A first sign-in through an external provider (OIDC, GitHub, Apple or SAML) SHALL create an account only when the realm's `auth.registration` policy admits the person, or when the provider sets `realms.<name>.federation.providers.<idp>.allow_new_users: true`. `allow_new_users` SHALL default to `false`.

- `open` SHALL admit everybody. `domain_restricted` SHALL admit only an account whose address is in `allowed_domains`. `invite_only` and `disabled` SHALL admit nobody.
- An account under a synthetic `…@fed.<idp>.local` address SHALL NOT match a domain in `allowed_domains`.
- A refused sign-in SHALL answer `403` and SHALL create no account, no link and no session. Its page SHALL be the same whether an account has the asserted address or not. The server's log SHALL name the reason and the setting that would change it.
- For an address that the provider did not mark as verified, the answer SHALL be the same whether an account has that address, had it until a recent deletion, or never had it, and SHALL create no second account for an address that is taken. That SHALL also hold when the same person signs in again.
- A linked account that still waits for verification SHALL get a new verification mail and no session.
- Each server SHALL send at most three mails an hour to one address for provider sign-ins. Addresses that the provider did not verify SHALL be counted together with registration, addresses that it verified on their own. The page SHALL be the same when no mail is sent.
- When the mail of a provider sign-in activates an account whose address was never verified, every password, passkey, second factor, session and provider link set before SHALL be removed in the same write. Only the external identity of that sign-in SHALL stay linked, and only when the mail was opened in the browser of the sign-in. A password, one-time code or provider link stored during the activation SHALL go too, and an account that is disabled meanwhile SHALL stay disabled. The audit log SHALL name what was removed.
- When a provider that verified the address sends a waiting account a mail, every verification, magic and password link mailed to that account before SHALL stop working.
- `link_existing_accounts: confirm` SHALL treat an account that was never active and whose address was never verified like `auto`: Hearth asks for no password and sends a mail to the address.
- An account SHALL be linked to at most one external identity of a provider. While the account waits and its address was never verified, a new link to the same provider SHALL remove the earlier one in the same write. For any other account, a second identity of the provider SHALL be refused.
- A user whose account is already linked to the provider SHALL sign in whatever the policy and `allow_new_users` say.
- `allow_new_users` SHALL NOT lift the realm's user quota, network policy or MFA rules.

- At start and at a reload, the server SHALL log a warning that names each provider without `allow_new_users` in a realm whose policy is `invite_only` or `disabled`.

#### Scenario: Registration is closed
- **WHEN** somebody without an account signs in through a provider without `allow_new_users`, in a realm without an `auth.registration` block
- **THEN** the answer is `403`, and the realm has no new user

#### Scenario: An unverified address that is taken
- **WHEN** the policy admits the address, the provider does not mark it as verified, and an account already has it
- **THEN** the answer is the "check your email" page that a free address gets, and the realm has no new user

#### Scenario: Somebody else registered the address first
- **WHEN** a stranger registered an address with a password and never verified it, and the owner then signs in through a provider that verified the address, with `link_existing_accounts` at `confirm` or `auto`, and opens the mailed link
- **THEN** the account belongs to the owner, and the stranger's password, sessions and provider links no longer work

#### Scenario: A company provider brings in its staff
- **WHEN** somebody without an account signs in through a provider with `allow_new_users: true`, while registration is closed
- **THEN** the account is created and the sign-in completes

#### Scenario: An address outside the allowed domains
- **WHEN** the policy is `domain_restricted`, and the provider asserts an address in another domain or no address
- **THEN** the answer is `403`, and the realm has no new user

### Requirement: An account without a sign-in method is linked through its address
With `link_existing_accounts: confirm`, an active account that has no password, no TOTP and no passkey SHALL be linked to an external identity only after the person opens a link that Hearth mails to the account's own address, or signs in to the account another way in the same browser.

- The link SHALL count only in the browser that made the external sign-in, for at most 10 minutes, and once.
- Opening the link SHALL link nothing by itself: the person confirms on a page.
- A stored passkey SHALL count whatever `mfa_methods` says.
- The link SHALL stop working when the account gets a password or passkey, or its address changes, or it is no longer active.
- Neither the mailed link alone nor the browser alone SHALL link the account.

#### Scenario: An invited person uses the company provider
- **WHEN** an invited person without a password signs in through a provider that verified the invited address, opens the mailed link in the same browser and confirms
- **THEN** the external identity is linked to the invited account, and the sign-in completes

#### Scenario: The link is opened somewhere else
- **WHEN** the mailed link is opened in a browser that did not make the external sign-in
- **THEN** the answer is `400`, and nothing is linked

### Requirement: A waiting account keeps no sign-in method when somebody else activates it
When a user update over SCIM, the admin API or the console changes the status of a `PendingVerification` account whose address is not verified and that never left that status before, Hearth SHALL remove the account's password, password history, TOTP secret, recovery codes, passkeys and external provider links in the same write as the new status. This SHALL hold for a change to `Active` and to `Disabled`. Hearth SHALL end the account's sessions before that write, and a verification, magic or password link issued before it SHALL no longer work. This SHALL hold on every node, whatever its clock says, and for a link that is opened at the same moment. An account that is not `PendingVerification`, whose address is verified, or that an administrator set back to `PendingVerification` SHALL keep its sign-in methods. Self-registration SHALL store the account and its password in one write.

Hearth SHALL record which kinds of methods were removed in the audit log, never a value. The admin API SHALL name them in the response header `Hearth-Removed-Sign-In-Methods`. The console SHALL say it on the edit page before the change and on the user's page after it, and SHALL let an administrator set a password only for a user who has no sign-in method, or whose methods the same save removes. A password that the realm's rules refuse SHALL leave the user as it was.

A verification or magic link SHALL prove only the address that it was sent to: after a change of the account's address it SHALL no longer work.

#### Scenario: The directory activates a self-registered account
- **WHEN** somebody registers an address, does not verify it, and a SCIM client then sends `active: true` for that account
- **THEN** the account is `Active`, and the password chosen at registration no longer signs in

#### Scenario: Off and on again
- **WHEN** a SCIM client sends `active: false` and then `active: true` for a waiting account
- **THEN** the password chosen at registration no longer signs in

#### Scenario: An account that never waited
- **WHEN** an active user is disabled and enabled again
- **THEN** the user's password still signs in

#### Scenario: Set back to waiting by an administrator
- **WHEN** an administrator sets an active user to `PendingVerification` and then to `Active`
- **THEN** the user's password still signs in, and links mailed before no longer work

#### Scenario: An imported account
- **WHEN** a user is imported as `PendingVerification` with a password hash, and an administrator then activates it
- **THEN** the imported password no longer signs in, because its source never verified the address

#### Scenario: A realm without email
- **WHEN** an administrator activates a waiting account on the console's edit page and enters a new password there
- **THEN** the new password signs in, and the one chosen at registration does not

#### Scenario: The address changes after the mail
- **WHEN** a verification link is sent to an address and the account then gets another address
- **THEN** the link answers as an invalid link does, and the new address stays unverified

### Requirement: The token-endpoint limit cannot be spent for someone else
The `token_per_minute` limit SHALL count a request that a confidential client completes against that client, from every address. It SHALL count every other request against its source address: a public client, failed client authentication, an unknown client and a failed grant. A request SHALL be refused before client authentication when either its address or the confidential client it names has reached the limit. A request that names a confidential client SHALL hold a place in the limit of that client until it is answered or its connection ends, so that simultaneous requests cannot exceed the limit. Pushed authorization requests SHALL have a separate limit of the same size.

#### Scenario: A stranger names a client
- **WHEN** one address sends more than `token_per_minute` requests that name a confidential client without its credentials
- **THEN** further requests from that address receive `429`
- **AND** the client itself is still served from another address

#### Scenario: Made-up clients
- **WHEN** one address sends more than `token_per_minute` requests, each naming another unknown client
- **THEN** the excess requests receive `429`

### Requirement: The end of a lockout
When a password lockout ends, its failure count SHALL start again from zero, and a new password SHALL end it. When a second-factor lockout ends, the count SHALL stay: the next wrong code SHALL lock again, and only a right code or an administrator SHALL clear the count. An administrator SHALL be able to end both lockouts by setting the user's status to active through the admin API. The per-IP login limit SHALL count only failures inside its window.

#### Scenario: One wrong password after the lockout
- **WHEN** a lockout has ended and one wrong password follows
- **THEN** the right password is accepted next

#### Scenario: One wrong code after the lockout
- **WHEN** a second-factor lockout has ended and one wrong code follows
- **THEN** the second factor is locked again

#### Scenario: Password reset while locked
- **WHEN** a locked user completes a password reset
- **THEN** the new password is accepted at once

#### Scenario: Slow failures from one address
- **WHEN** one address fails to sign in once every 10 seconds, with a limit of 10 failures in 60 seconds
- **THEN** the address is not blocked

### Requirement: The binding cookie cannot be set by another host
On a secure request the cookie that binds a login state to the browser SHALL be named `__Host-hearth_fed_bind`, and only that name SHALL be read. On a request without TLS it SHALL be named `hearth_fed_bind`.

#### Scenario: A cookie from a sibling host
- **WHEN** a secure callback carries a matching MAC only in a cookie named `hearth_fed_bind`
- **THEN** the callback is refused

### Requirement: A registration mail opened in another browser
The mail of a self-registration SHALL activate the account with one click only in the browser that registered. In any other browser, the page SHALL ask for the password chosen at registration, or let the person choose a new one, while the account waits for verification, its address was never verified and it has a password.

- Every answer to an accepted registration SHALL mark the browser with a cookie that is bound to the mailed link. The answer SHALL be the same for a free, a waiting, a taken and a recently deleted address, in status, body, headers and cookie names and attributes. It SHALL hash the password at the same cost.
- The right password SHALL activate the account and keep everything that was set before.
- A wrong password SHALL count like a failed sign-in, for the account and for the source address. It SHALL NOT use up the link.
- A new password SHALL follow the realm's password policy. In one write it SHALL replace the password, remove second factors, passkeys and provider links, and activate the account. It SHALL end all sessions and every link mailed to the account before. The audit log SHALL name what was removed.
- The link SHALL be used up in the write that activates the account, so it works once, also when two browsers use it at the same moment. A password that changes during the confirmation SHALL activate nothing.
- The page SHALL NOT say who registered or when.
- The mail of the first administrator and the mail of a provider sign-in SHALL NOT ask for a password.

#### Scenario: The mail is opened in the browser that registered
- **WHEN** a person registers and opens the mailed link in the same browser
- **THEN** one click activates the account

#### Scenario: The mail is opened on a phone
- **WHEN** a person registers on a computer, opens the link on a phone and enters the password of the registration
- **THEN** the account is active and the password works

#### Scenario: Somebody else registered the address
- **WHEN** the owner of the address opens the link and chooses a new password
- **THEN** the account is active, the new password works, and the password of the registration does not

#### Scenario: Nothing is entered
- **WHEN** the link is confirmed in another browser without a password
- **THEN** the account still waits, and the link still works

### Requirement: A refused sign-in does not show whether the account exists
The sign-in page SHALL answer a refused email and password at a multiple of 500 ms after the request arrived, for a known address and for an unknown one. For an unknown address the server SHALL verify the password against a comparison hash that has the realm's current Argon2id cost. The wait SHALL NOT hold a place in the password-hashing gate.

#### Scenario: An imported account and an unknown address
- **WHEN** a wrong password is sent for an account with an imported bcrypt hash and for an address without an account
- **THEN** both answers are `401` and neither comes before 500 ms

#### Scenario: The realm's cost changes
- **WHEN** an operator raises `password_memory_cost`
- **THEN** the next sign-in with an unknown address costs as much as one with a password that was hashed after the change

### Requirement: Who can accept an organization invitation
An invitation SHALL be accepted only by the owner of the invited address. When an account with that address exists, the server SHALL require a session of that account and SHALL refuse any other caller with `HEARTH_INVITATION_REQUIRES_SIGN_IN`. When no account exists, the server SHALL require a password that meets the realm's rules, and SHALL create the account as active with a verified address. An account that waits for verification and was never verified SHALL be treated as new, and its earlier sign-in methods SHALL be removed. The account, the membership and the spent invitation SHALL be stored in one conditional write. The mailed link SHALL name the realm of the organization.

#### Scenario: An existing user opens the link without a session
- **WHEN** the invited address has an account and nobody is signed in
- **THEN** the page asks the person to sign in, and no membership is created

#### Scenario: Another user is signed in
- **WHEN** a user with a different address accepts the invitation
- **THEN** the server refuses, and the invitation stays open

#### Scenario: A new person accepts
- **WHEN** the invited address has no account and the person sets a valid password
- **THEN** the account is active, its address is verified, it is a member, and the link does not work again

#### Scenario: The password is refused
- **WHEN** the password does not meet the realm's rules
- **THEN** no account is created and the invitation stays open

### Requirement: Registration with an invitation
In a realm with `mode: invite_only`, registration SHALL succeed only with the token of an open invitation for the same address, and SHALL accept that invitation in the same step. A token that is missing, unknown, expired, spent or for another address SHALL be refused.

#### Scenario: The invited address registers
- **WHEN** a person registers with the token of an open invitation for their address
- **THEN** the account is active and is a member of the organization

#### Scenario: The token belongs to another address
- **WHEN** a person registers with a token that was sent to another address
- **THEN** registration is refused

### Requirement: The user quota counts for every way to create a user
`max_users` SHALL be checked for a user created through the admin API, the console, SCIM, an outside provider, registration or an invitation. Registration SHALL check it before it looks up the address, so that its answer does not depend on whether the address has an account. The count and the write are separate steps: simultaneous creations MAY pass the limit by as many as run at the same moment, and the next creation SHALL be refused.

#### Scenario: The realm is full
- **WHEN** a realm holds `max_users` users and any of these ways would create another
- **THEN** no user is created and the error is `HEARTH_QUOTA_EXCEEDED`

#### Scenario: Two users are created at the same moment
- **WHEN** one place is left and two creations run at the same moment
- **THEN** both can succeed, and the next one is refused

### Requirement: A refused password creates nobody
Where an administrator sets the first password of a new account, and in the first setup, the server SHALL check the password before it stores the account, and SHALL store both in one write. The first setup SHALL be repeatable with the same address until its mail was accepted for delivery. Outside dev mode it SHALL be closed once an administrator is active.

#### Scenario: The next try works
- **WHEN** the password is refused and the form is submitted again with the same address and a valid password
- **THEN** the account is created

#### Scenario: The setup mail fails
- **WHEN** the verification mail of the first setup cannot be sent
- **THEN** the setup link still works, and submitting the same address again sends a new mail

#### Scenario: An administrator is active
- **WHEN** an administrator is active and the setup link is opened
- **THEN** the page is not available, and no new setup token is made at the next start

### Requirement: A waiting user can get a new verification link
The server SHALL send a new working verification link when somebody registers the address of an account that waits for verification, and when a waiting user signs in with the right password. Earlier links SHALL keep working. A sign-in SHALL send at most one such mail an hour. Registering the address of any other account SHALL send its owner a mail without a token that points to the sign-in page. The registration page SHALL show the same text in every case.

#### Scenario: The first mail was lost
- **WHEN** a waiting user registers again
- **THEN** a mail with a working link is sent

#### Scenario: The address has an active account
- **WHEN** somebody registers the address of an active account
- **THEN** the page is the same as for a new address, and the owner gets a mail that says that the account exists

### Requirement: The verification page of a sign-in limits its mails
The page SHALL send at most one mail an hour when it is opened, and further mails only on a form submission that carries the page's token, at most three mails an hour in total. The mails SHALL pass the outbound email limits.

#### Scenario: The page is reloaded
- **WHEN** the page is opened again within the hour
- **THEN** no mail is sent

#### Scenario: The button is used too often
- **WHEN** three mails were sent within the hour and the button is used again
- **THEN** no mail is sent and the page says so

### Requirement: A used link from a mail proves the address of a waiting account
A password reset link, a link to set a first password, or a magic link that is used SHALL activate an account that waits for verification and SHALL mark its address as verified.

- If the address was never verified, the same write SHALL remove the password, the password history, second factors, passkeys and provider links that were set before. A password that the link sets SHALL be stored in that write. The accounts of the system realm SHALL keep their sign-in methods. An account that was active before and that an administrator set back to waiting SHALL be treated the same. Consents given to apps SHALL stay.
- The write SHALL end all sessions and every link mailed before. The audit log SHALL name what was removed.
- If the account, its sign-in methods or its access changes at the same moment, the server SHALL check the link again before it activates the account.
- An account that is active or disabled SHALL keep its status, its sign-in methods and the state of its address.
- An account that a magic link creates SHALL be active with a verified address.

#### Scenario: The verification mail was lost
- **WHEN** a waiting user asks for a password reset and sets a new password with the mailed link
- **THEN** the account is active, and the new password signs in

#### Scenario: Somebody else registered the address
- **WHEN** the owner of the address signs in with a magic link
- **THEN** the account is active, and the password of the registration does not work

#### Scenario: The account is disabled
- **WHEN** a password reset link is used for a disabled account
- **THEN** the account stays disabled

### Requirement: The account page says when no password is set
If a realm allows passwords and the signed-in user has none, the account page SHALL say that no password is set and SHALL link to the page that mails a link to set one, in place of the form that asks for the current password.

#### Scenario: The magic link removed a password that nobody proved
- **WHEN** the owner of the address signs in with a magic link and opens the account page
- **THEN** the page says that no password is set and links to the page that mails a link to set one

#### Scenario: The realm does not allow passwords
- **WHEN** a user without a password opens the account page of a realm that does not allow passwords
- **THEN** the page does not offer to set one

### Requirement: Deleting a user withdraws invitations to the address
Deleting a user SHALL withdraw every open invitation to the user's address in that realm, and the audit log SHALL record each one. Invitations that the user sent to other addresses SHALL stay valid.

#### Scenario: An invited user is deleted
- **WHEN** a user with an open invitation is deleted
- **THEN** the invitation link does not work, and an administrator can invite the address again

### Requirement: One address holds a limited number of connections
The server SHALL limit the connections of one client address, an IPv4 address or an IPv6 `/64`, to `operational.max_connections_per_ip` (default 64, `0` for no limit). Peers in `server.trusted_proxies` SHALL be exempt.

At the limit, the server SHALL accept a new connection and close the connection of the same address that has been idle longest, also before the 75 seconds for a connection without a request are over. It SHALL NOT choose a connection that is in its TLS handshake, has a request in progress or has begun to send one, or a connection of another address. Over HTTP/2 it SHALL send `GOAWAY` first and SHALL close the connection at the latest after 5 seconds. At most a quarter of the limit, rounded up, SHALL be closing in this way at a time, and these connections SHALL still count against `operational.max_connections`.

When no connection can make room, the server SHALL close the new connection, count it in `hearth_connections_refused_per_ip_total`, and log a warning at most once a minute for each address.

#### Scenario: Most connections are idle
- **WHEN** an address holds 64 idle connections and opens one more
- **THEN** the new connection is served, and the one that has been idle longest is closed

#### Scenario: Every connection is busy
- **WHEN** an address holds 64 connections with a request in progress and opens one more
- **THEN** the new connection is closed and the 64 requests are answered

#### Scenario: A request arrives together with a new connection
- **WHEN** a request reaches the server on an idle connection before that connection is asked to close
- **THEN** the request is answered

#### Scenario: Many new connections from one address
- **WHEN** one address keeps opening connections
- **THEN** no connection of another address is closed for them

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

### Requirement: Realm names in hearth.yaml
Hearth SHALL refuse a file that declares a realm with a reserved name, or with a name in `security.reserved_slugs`, and SHALL name the realm.

#### Scenario: A reserved realm name
- **WHEN** `hearth.yaml` declares a realm named `login`
- **THEN** `hearth config validate` and the start refuse the file, and nothing is written

### Requirement: Refused returns from a provider are recorded
Every return from an outside sign-in provider that Hearth refuses SHALL write one audit event with the reason and the client's address, also when Hearth refuses it before it reads the provider's answer. For SAML the event SHALL be `saml_login_failed`, for other providers `login_failed` with the method `federation`. A refusal by the realm's network list SHALL be recorded as that refusal, without the method `federation`. A request that carries none of the fields of a provider's answer (no `state`, no `SAMLResponse`) SHALL write no event. A fault of the server itself SHALL NOT be recorded as a refusal of the provider's answer.

#### Scenario: A SAML answer arrives in another browser
- **WHEN** a SAML answer arrives without the cookie of the browser that began the sign-in, and no connector accepts it as a portal entry
- **THEN** the realm's audit log holds one `saml_login_failed` event with the reason `browser` and the client's address

#### Scenario: The user cancels at the provider
- **WHEN** a provider returns the user with the error `access_denied`
- **THEN** the realm's audit log holds one `login_failed` event with the method `federation` and the reason `denied`

#### Scenario: The provider refuses for another cause
- **WHEN** a provider returns the user with another error, such as `invalid_scope`
- **THEN** the realm's audit log holds one `login_failed` event with the method `federation` and the reason `provider_refused`

### Requirement: Records of provider sign-ins are limited per realm
A server SHALL record at most 600 begun provider sign-ins of a realm in 10 minutes, all providers together. The ones left out SHALL be counted, and the next recorded one SHALL hold their number in `not_recorded`. `saml_login_failed` events SHALL share the limit of failed sign-ins. The two limits SHALL be counted apart.

#### Scenario: A flood of begun sign-ins
- **WHEN** a realm has recorded 600 begun provider sign-ins in the current window
- **THEN** a further begun sign-in works and writes no event
- **AND** a failed sign-in is still recorded

### Requirement: A provider sign-in that the realm or the account forbids returns to the login page
A provider sign-in into a realm that is not active, or into a disabled account, SHALL be refused with a return to the login page. It SHALL NOT write a completed sign-in.

#### Scenario: The realm is suspended
- **WHEN** a provider confirms a user for a suspended realm
- **THEN** the browser returns to the login page with an error and gets no session
- **AND** the audit log holds a failed sign-in with the reason `realm_suspended` and no completed one

### Requirement: An expired invitation does not block a new one
Inviting an address that has an open invitation of the same organization SHALL be refused with `HEARTH_INVITATION_DUPLICATE`. An invitation that expired SHALL NOT count as open. Revoking an expired invitation SHALL leave a newer open invitation of the same address unchanged. An invitation SHALL be deleted 90 days after its `expires_at`.

#### Scenario: A new invitation after the first expired
- **WHEN** an administrator invites an address whose earlier invitation expired
- **THEN** the new invitation is created

#### Scenario: The first invitation is still open
- **WHEN** an administrator invites an address that has an open invitation
- **THEN** the server refuses

### Requirement: Deleting a user deletes the links mailed to the user
Deleting a user SHALL delete the sign-in, password, verification and address-change links of that user. After the deletion only the reservation of the address (A-20) and the audit log SHALL hold the address.

#### Scenario: A user with open links is deleted
- **WHEN** a user who asked for a password link is deleted
- **THEN** no row of the realm except the reservation holds the address

### Requirement: A clock far ahead deletes nothing by age
The server SHALL store the time of its cleanup. When the clock is more than one day ahead of that time, the cleanup and the audit prune SHALL delete nothing until the server has run for about 24 hours. Without a stored time, the newest audit event from before the start SHALL take its place. In a cluster the leader decides. Each start in such a pause SHALL log a warning that names both times.

#### Scenario: A start with a clock 100 days ahead
- **WHEN** a server starts with a clock 100 days ahead
- **THEN** no audit event and no expired row is deleted for about 24 hours

### Requirement: A pause of the cleanup ends
The server SHALL store how long a pause has lasted, so that a restart does not begin it again. The pause SHALL end when the clock is corrected.

#### Scenario: Daily restarts after a long stop
- **WHEN** a server that was switched off for three days restarts after every 23 hours
- **THEN** the cleanup goes on in the second run

#### Scenario: The clock is corrected
- **WHEN** the clock is corrected during the pause
- **THEN** the next run deletes only what is expired by the right clock

### Requirement: A-53 Device cookies
After a sign-in completes on the hosted pages, the server SHALL set a device cookie for the realm and the account. A sign-in is complete when every factor the realm requires has passed. The cookie SHALL be named `__Host-hearth_device_<realm-id>`, where `<realm-id>` is the realm UUID in simple form. It SHALL be `Secure`, `HttpOnly`, `SameSite=Lax` and `Path=/`. Its `Max-Age` SHALL be `ttl_days` days. Its value SHALL be authenticated with a key that belongs to the realm and that every cluster node can verify. Its value SHALL bind the cookie to the normalized login identifier that the user submitted. The value SHALL NOT contain the identifier, the user id or any other personal data in readable form.

A login-form attempt SHALL be **trusted** when it carries a device cookie for the realm that meets all of these conditions:

- The authentication tag verifies, with a constant-time comparison.
- The cookie is not older than `ttl_days`.
- The cookie is bound to the identifier submitted in this attempt.
- The cookie is not denied on this node.

Every other attempt SHALL be **untrusted**. The check SHALL read no stored record. It SHALL take the same path for an address with an account and for one without.

A trusted attempt SHALL get these treatments:

- The KDF admission gate SHALL admit it before every untrusted attempt (see `credential-hashing`).
- The per-account lockout of `login_per_account` SHALL NOT refuse it, unless the account's current password was set after the cookie was issued.
- A-54 SHALL NOT challenge it.

The admin console's login form SHALL treat a device cookie of the system realm the same way for the lockout. Its attempts use the admin gate, which has one class.

All other guards SHALL apply to a trusted attempt as to an untrusted one.

At most one trusted attempt per account SHALL run or wait on a node at a time. While it does, every other attempt for that account SHALL be untrusted, also with a valid device cookie. An attempt that waits for the CAPTCHA provider (A-3 or A-16) SHALL NOT hold this place.

An account SHALL have at most 10 trusted attempts per node that begin a password check inside 15 minutes, right and wrong passwords together. Further attempts for that account SHALL be untrusted. An attempt that the gate sheds, or that a challenge stops, SHALL NOT count.

When the account's current password was set after the cookie was issued, the attempt SHALL be checked and counted by `login_per_account` as an untrusted attempt is. The server SHALL decide this after the attempt passed the admission gate. An upgrade of the stored hash does not set a new password.

In every other case a trusted attempt SHALL NOT change the count of `login_per_account`: a wrong password does not add to it, and a right password does not clear it. A wrong password on a trusted attempt SHALL still write the `login_failed` audit event.

A wrong password on a trusted attempt SHALL count as a failure of that device cookie. When one device cookie reaches `max_failures` failures in its lifetime, however slowly, the node SHALL deny that cookie until it expires. A denied cookie SHALL make its attempts untrusted. A node SHALL remember at most `deny_list_capacity` denied cookies, and separately the failures of as many other cookies, and SHALL drop the cookies that expire first. Thus failures that deny no cookie never push out a denied one. Each successful sign-in SHALL replace the cookie with a new one.

| Key (`security.device_cookies.*`) | Default | Meaning |
|-----|---------|---------|
| `enabled` | `true` | Whether device cookies are issued and checked |
| `ttl_days` | `90` | Lifetime of one device cookie |
| `max_failures` | `5` | Wrong passwords per device cookie before it is denied |
| `deny_list_capacity` | `100000` | Denied cookies that a node remembers, and separately cookies with fewer failures |

#### Scenario: A completed sign-in sets the cookie
- **WHEN** a user completes a sign-in on the hosted login page
- **THEN** the response sets `__Host-hearth_device_<realm-id>` with `Secure`, `HttpOnly`, `SameSite=Lax` and `Path=/`
- **AND** the cookie value does not contain the user's email address or user id

#### Scenario: An open required action sets no cookie
- **WHEN** a sign-in on the hosted pages still owes a required action
- **THEN** no device cookie is set until the action is done and the session starts

#### Scenario: A password alone does not set the cookie when MFA is required
- **WHEN** a user whose sign-in requires a second factor submits the correct password and has not yet passed the second factor
- **THEN** no device cookie is set

#### Scenario: A real user signs in while the account is locked by an attacker
- **WHEN** an attacker without a device cookie locks an account by `login_per_account.max_failures` wrong passwords
- **AND** the account's owner then submits the correct password from a browser that holds a valid device cookie for that account
- **THEN** the lockout does not refuse the owner's attempt
- **AND** the owner signs in
- **AND** the lockout stays in force for attempts without a valid device cookie

#### Scenario: An operator signs in while an attacker locks the admin login
- **WHEN** an attacker without a device cookie locks an operator's account on the admin console's login form
- **AND** the operator submits the correct password there from a browser that holds a valid device cookie for that account
- **THEN** the lockout does not refuse the operator's attempt, and the second factor is still required

#### Scenario: A cookie for another account does not help
- **WHEN** an attempt carries a valid device cookie that is bound to a different identifier than the one submitted
- **THEN** the attempt is untrusted
- **AND** the per-account lockout applies to it

#### Scenario: A forged or expired cookie does not help
- **WHEN** an attempt carries a device cookie whose tag does not verify, or one older than `ttl_days`
- **THEN** the attempt is untrusted

#### Scenario: A stolen cookie is limited
- **WHEN** attempts that carry one device cookie submit `max_failures` wrong passwords, also over several days
- **THEN** later attempts with that cookie are untrusted on that node until the cookie expires

#### Scenario: One trusted attempt per account at a time
- **WHEN** a trusted attempt for an account waits at the KDF admission gate
- **AND** a second attempt for the same account arrives with a valid device cookie
- **THEN** the second attempt is untrusted

#### Scenario: Correct sign-ins cannot fill the trusted queue
- **WHEN** 10 trusted attempts for one account began a password check inside 15 minutes
- **THEN** the next attempt for that account is untrusted, also with a valid device cookie
- **AND** an attempt after the window is trusted again

#### Scenario: A password change ends the exemption from the lockout
- **WHEN** the password of an account is set after a device cookie for it was issued
- **AND** the account is locked by `login_per_account`
- **THEN** the lockout refuses an attempt with that cookie
- **AND** wrong passwords with that cookie count for the lockout

#### Scenario: A pending challenge does not hold the place of the account
- **WHEN** a trusted attempt is challenged by A-16 and waits for the CAPTCHA provider
- **AND** the user signs in from another address with a valid device cookie
- **THEN** the second attempt is trusted

#### Scenario: The other guards apply to a trusted attempt
- **WHEN** an attempt with a valid device cookie comes from an IP that A-16 challenges or that `login_per_ip` refuses
- **THEN** the attempt is challenged or refused as an untrusted one is

#### Scenario: The cookie is renewed
- **WHEN** a user signs in successfully with a valid device cookie
- **THEN** the response sets a new device cookie whose value differs from the old one

#### Scenario: The guard is turned off
- **WHEN** `security.device_cookies.enabled` is `false`
- **THEN** no device cookie is set
- **AND** every login-form attempt is untrusted

### Requirement: A-54 Challenge under KDF pressure
While the shared KDF admission gate is under pressure (see `credential-hashing`), the server SHALL challenge every untrusted login-form attempt before it takes a permit. The challenge SHALL be answered as the A-16 table says for a configured provider. A trusted attempt (see A-53) SHALL NOT be challenged by this guard. The admin console's login form and the JSON sign-in endpoints SHALL NOT be challenged by this guard. A challenge by this guard SHALL NOT count as an A-16 failure; a token that the provider rejects SHALL. A token that the provider verifies SHALL let that one attempt continue to the admission gate. It SHALL NOT clear the pressure state. When no CAPTCHA provider is configured, this guard SHALL allow every attempt.

Every challenge by this guard SHALL write an `AbuseDetected` audit event with metadata `ip`, `username`, `guard: "a54"` and `surface: "ui"`. At most one event SHALL be written per realm in each pressure window; it names the IP and the username of the first challenge.

| Key | Default | Meaning |
|-----|---------|---------|
| `security.captcha.kdf_pressure` | `true` | Whether this guard runs when a CAPTCHA provider is configured |

#### Scenario: A flood with a provider configured
- **WHEN** a CAPTCHA provider is configured and the shared KDF gate is under pressure
- **AND** an untrusted attempt is submitted on the login form without a CAPTCHA token
- **THEN** the response is the login page with the provider's widget at `<!-- captcha-widget-slot -->`
- **AND** no Argon2 work is done for the attempt
- **AND** an `AbuseDetected` audit event with `guard: "a54"` is written

#### Scenario: Many challenges write one event
- **WHEN** challenged attempts arrive in one pressure window from many addresses with many usernames
- **THEN** one `AbuseDetected` event with `guard: "a54"` is written for the realm

#### Scenario: A solved challenge continues
- **WHEN** the gate is under pressure and an untrusted attempt carries a CAPTCHA token that the provider verifies
- **THEN** the attempt continues to the KDF admission gate

#### Scenario: A trusted attempt is not challenged
- **WHEN** the gate is under pressure and an attempt is trusted by A-53
- **THEN** this guard does not challenge the attempt

#### Scenario: No pressure, no challenge
- **WHEN** the shared KDF gate is not under pressure
- **THEN** this guard does not challenge any attempt

#### Scenario: No provider configured
- **WHEN** no CAPTCHA provider is configured and the gate is under pressure
- **THEN** this guard allows every attempt
- **AND** the admission gate sheds excess attempts as it does without this guard

### Requirement: The end of a sign-in ends the apps opened from it
When a sign-in ends because the user signs out, because the user or an administrator ends it, or because the limit of concurrent sessions evicts it, the sessions of all apps and devices that were approved in it SHALL end in the same write. Two cases take more than one write: more than 500 sessions, and sessions that open during each of the first attempts. An app that is being opened at that moment SHALL get no usable token. Ending the session of one app SHALL end only that session. When a session cannot be ended, the request SHALL answer with an error, and a retry SHALL end what is left.

An idle or an absolute timeout ends each session by its own deadlines.

#### Scenario: An administrator ends a sign-in
- **WHEN** an administrator ends the browser session of a user who opened two apps from it
- **THEN** the refresh tokens of both apps are refused

#### Scenario: One app is ended
- **WHEN** a user ends the session of one app
- **THEN** the browser session and the other apps stay valid

#### Scenario: The sign-out cannot be stored
- **WHEN** a user signs out and the write fails
- **THEN** the page answers with an error, the browser keeps its session cookie, and a second sign-out ends the session and its apps

### Requirement: A new sign-in replaces the one in the same browser
When the same user signs in again in a browser that still holds a live session, the new sign-in SHALL replace the old one, and the app sessions opened from the old one SHALL belong to the new one. When another user signs in, or the same person signs in to another realm, the old sign-in SHALL end with its apps. The old sign-in SHALL stay as it is until all steps of the new one are done, required actions included.

This SHALL also hold when the old sign-in has run out but an app opened from it is still signed in, and when the browser sends a sign-in that another one has already replaced: the sign-in that is current in that browser then takes its place. A new sign-in SHALL close a required action that is still open in the same browser. When the provider posts its answer (SAML and Apple), the browser does not send its session cookie along; the session in which the sign-in began SHALL then count as the old one.

When an app or a device approval needs a second factor that the user holds and the realm offers, and the sign-in did not prove it, Hearth SHALL end the browser session, so that the next request asks for a sign-in, and SHALL keep the other apps signed in. A request with `prompt=none` SHALL leave the browser session as it is.

#### Scenario: The user confirms a sign-in
- **WHEN** a user opened an app and signs in again in the same browser
- **THEN** the app stays signed in
- **AND** a later sign-out ends it

#### Scenario: Another user signs in
- **WHEN** another user signs in in the same browser
- **THEN** the apps that the first user opened from it are signed out

#### Scenario: Another user signs in through a SAML provider
- **WHEN** a browser that holds the session of one user starts a SAML sign-in, and the assertion names another user
- **THEN** the session of the first user ends

#### Scenario: The sign-in ran out before the app
- **WHEN** a sign-in has run out, an app opened from it is still signed in, and another user signs in in the same browser
- **THEN** the app is signed out

#### Scenario: The sign-in page is sent twice
- **WHEN** a browser sends the sign-in page twice with the same old sign-in, and the user signs out afterwards
- **THEN** the apps of the old sign-in are signed out

#### Scenario: A required action in another tab
- **WHEN** one user has a required action open in one tab and another user signs in in a second tab
- **THEN** the first tab signs nobody in, and the browser stays with the second user

#### Scenario: A sign-in that is not finished
- **WHEN** a user who is signed in starts another sign-in in the same browser and has not yet done its required action
- **THEN** the old sign-in and its apps stay signed in

#### Scenario: An app needs a second factor
- **WHEN** a user who holds a second factor signed in without it and opens an app that needs one
- **THEN** the browser session ends, and the apps opened from it stay signed in

### Requirement: A client cannot hold a connection without progress
The server SHALL answer `504` when the JSON body of a request does not arrive within `operational.request_timeout_secs`, on every route and before it checks credentials. The server SHALL close a connection when its client takes no response bytes for `operational.request_timeout_secs`, or for ten times as long after a successful response of more than 1 MiB on that connection. A client that takes some bytes within that time SHALL keep its connection. The server SHALL log a warning with the route and the number of bytes sent when it closes a connection for this reason.

The server SHALL close a connection on which no request has been in progress for 75 seconds, counted from the accept or from the end of the last request. Over HTTP/2 it SHALL send `GOAWAY` first. A request is in progress from its complete head until its response is sent or dropped. `PING` and `SETTINGS` frames and an unfinished head SHALL NOT count as a request. A head that has begun over HTTP/1.1 SHALL be complete within `operational.header_read_timeout_secs`.

#### Scenario: A body that never ends
- **WHEN** a client without credentials sends part of a JSON body to `/admin/backup` and then nothing
- **THEN** the server answers `504` after `operational.request_timeout_secs`

#### Scenario: A client that stops reading
- **WHEN** a client sends requests and reads no response
- **THEN** the server closes the connection after `operational.request_timeout_secs`

#### Scenario: A slow download of a large file
- **WHEN** a client reads the first megabytes of a backup fast and then 50 KB/s
- **THEN** it gets the whole file

#### Scenario: A large download that stops
- **WHEN** a client stops reading a response of more than 1 MiB
- **THEN** the server closes the connection after ten times `operational.request_timeout_secs`, logs a warning, and the client sees an incomplete response

#### Scenario: An HTTP/2 connection without a request
- **WHEN** a client opens an HTTP/2 connection, answers every `PING` and sends no complete request
- **THEN** the server sends `GOAWAY` and closes the connection after 75 seconds

#### Scenario: An event stream
- **WHEN** the server writes to a response for longer than 75 seconds, with pauses of any length
- **THEN** the connection stays open until the response ends

#### Scenario: An HTTP/2 response that is never taken
- **WHEN** a client asks for a resource and gives the stream no window
- **THEN** the server closes the connection after `operational.request_timeout_secs`

#### Scenario: A pause between two requests
- **WHEN** a client sends its next request 70 seconds after the last response
- **THEN** the server answers it on the same connection

### Requirement: Refused sign-ins are recorded with their method and address
Every refused sign-in SHALL write a `login_failed` audit event that names the method and the client's address when the server knows it. This covers Hearth's own sign-in: a password, a passkey, a sign-in link and a second factor. It covers a right proof for an account that is disabled, unverified, or closed while the person signs in. One refusal SHALL write one event. An attempt that stops before the check (a locked account, a limit for the address, an abuse guard, a method that the realm does not offer, except a sign-in link that is opened in the browser) SHALL write none. The refusal of a disabled account SHALL be recorded when the sign-in would open the session. A name that matches no account SHALL be recorded as `unknown_account`, never as typed.

#### Scenario: A passkey is refused
- **WHEN** a sign-in with a passkey fails its check
- **THEN** the realm's audit log holds a `login_failed` event with the method `passkey` and the client's address

#### Scenario: The right password for a disabled account
- **WHEN** a person gives the right password of a disabled account, and the second factor if the sign-in asks for one
- **THEN** the realm's audit log holds one `login_failed` event about that user with the method `password`, the reason `account_disabled` and the client's address

### Requirement: Refusals by the network list are recorded apart
A refusal by the realm's network list SHALL write a `login_failed` audit event with the reason `network_policy` and the client's address. The list is checked before any proof, so the event SHALL name a method and a user only when a session or a finished sign-in shows them. These events SHALL have a limit of their own, of the same size as the limit for failed sign-ins.

#### Scenario: The network list refuses a sign-in page
- **WHEN** an address that the realm's network list refuses opens a sign-in
- **THEN** the realm's audit log holds a `login_failed` event with the reason `network_policy`, the client's address and no method

### Requirement: The record tells claims, steps and faults apart
An event about an account that the caller only claimed SHALL say so. An event about the second step SHALL name the factor and the stage. A fault of the server itself SHALL NOT be recorded as a failed sign-in.

#### Scenario: A refused passkey names an account
- **WHEN** a refused passkey answer names a user that exists in the realm
- **THEN** the event is about that user and says that the account is only claimed

#### Scenario: Storage fails during a sign-in
- **WHEN** a storage error stops a sign-in
- **THEN** no `login_failed` event is written for it

### Requirement: The record of failed sign-ins is limited per realm
A server SHALL record at most 600 failed sign-ins of a realm in 10 minutes. Known and unknown accounts SHALL share this limit, so that the time of an answer does not show whether an account exists. Failed sign-ins over the limit SHALL be counted, and the next recorded event SHALL hold their number in `not_recorded`. The limit SHALL NOT apply to `login_locked` or to wrong codes of a second factor, which the account's own limits bound.

#### Scenario: A flood of failed sign-ins
- **WHEN** a realm has recorded 600 failed sign-ins in the current window and another one fails
- **THEN** no event is written for it, for a known or an unknown account
- **AND** the first failed sign-in after the window writes an event whose `not_recorded` counts the ones left out

#### Scenario: Another realm during a flood
- **WHEN** one realm is over its limit and a sign-in fails in another realm
- **THEN** the other realm records it

### Requirement: Registrations from one address are limited per hour
Each server SHALL accept at most `security.rate_limiting.registration_per_hour` registrations (default 10) from one source address (IPv6 per /64) in any hour, over all realms. Each form that the server takes up SHALL count, also one for an address that has an account and one whose password is then refused as leaked. `0` SHALL disable this limit and SHALL log a warning at the start. The limit of three registrations per hour for one mail address SHALL stay in force.

#### Scenario: The eleventh registration in an hour
- **WHEN** one address has registered ten times within the last hour and registers again
- **THEN** the server refuses with `429`

#### Scenario: A steady trickle
- **WHEN** one address registers once every 50 minutes
- **THEN** each registration is accepted

### Requirement: A verification mail that was not sent does not count
When the transport refuses a verification mail, the server SHALL NOT count it against the hourly limit of the verification mails that a sign-in sends. The next sign-in with the right password SHALL send a new mail. The registration form itself SHALL still count.

#### Scenario: The mail server is down during a registration
- **WHEN** the mail of a registration could not be sent, and the person signs in with the right password after the mail server is back
- **THEN** a new verification mail is sent

### Requirement: Registration in a realm without passwords
In a realm whose `allowed_auth_methods` has no `password`, the registration page SHALL ask for no password, and registration SHALL NOT store one, also when the request carries one. After the address is verified, the person SHALL sign in with a magic link where `magic_link` is allowed. Where the realm allows `passkey` and neither `password` nor `magic_link`, the server SHALL lead the person from the verification to the set-up of a passkey. In a realm with open registration, a person who left that page SHALL get a new verification mail by registering again, with the same answer on the page as for every address. This is an exception to "A waiting user can get a new verification link". In an invite-only realm the code is spent, and an administrator SHALL be able to send the person a new mail. An account that is linked to an outside provider SHALL NOT be opened in this way.

#### Scenario: Only mail links are allowed
- **WHEN** a person registers and verifies the address
- **THEN** no password credential exists, and a magic link signs the person in

#### Scenario: Only passkeys are allowed
- **WHEN** a person registers and confirms the verification link
- **THEN** the server shows the set-up of a passkey

#### Scenario: A request carries a password anyway
- **WHEN** a registration request in such a realm has a password
- **THEN** the password is not stored

### Requirement: Registration is not offered when it cannot succeed
In a realm with a required user attribute that does not have `ask_user`, no page SHALL offer registration, and the registration page SHALL say why it is closed. `hearth config validate` and the server start SHALL warn when such a realm has a registration policy other than `disabled`. When a first sign-in with a magic link cannot create the account for this reason, the page SHALL say so.

#### Scenario: A required attribute and an open registration
- **WHEN** a realm has `registration.mode: open` and a required user attribute without `ask_user`
- **THEN** the sign-in page has no "Create account", and `hearth config validate` prints a warning that names the realm

### Requirement: A request for a password link does not wait for the account
When a person asks for a mail with a password link, the answer SHALL NOT wait for the lookup of the account. The lookup, the token and the mail SHALL follow off the request path, so that the time of the answer does not depend on whether the address has an account. The same SHALL hold for a sign-in link.

#### Scenario: Known and unknown address
- **WHEN** somebody asks for a password link, once for an address with an account and once for an address without one
- **THEN** both requests get the same answer, and neither waits for the lookup

### Requirement: Counters of attempts are bounded in memory
Each in-memory map that counts sign-in failures by address, registrations by address or by email address, and requests for a sign-in link or a password reset by email address SHALL hold at most 100 000 entries. When a map is full, the entries that expire first SHALL be dropped.

#### Scenario: A flood of new addresses
- **WHEN** sign-ins fail from more than 100 000 different addresses
- **THEN** the server holds at most 100 000 counters for them
