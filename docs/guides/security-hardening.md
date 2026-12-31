# Security Hardening Guide

This guide documents security configuration recommendations for Hearth deployments. It is
aimed at production operators and complements the default configuration documented in
[docs/guides/configuration-reference.md](configuration-reference.md).

## Session TTL

### Default and recommended values

The `session_ttl` option controls how long a session remains valid after issuance or last
refresh. The built-in default is `24h`.

| Deployment context | Recommended `session_ttl` |
|---|---|
| High-security / admin consoles | `1h`–`4h` |
| Standard enterprise SaaS | `8h`–`24h` |
| Consumer applications | `7d`–`30d` |
| **Maximum recommended** | **`30d`** |

**Do not set `session_ttl` above 30 days.** Long-lived sessions increase the window of
exposure for stolen session tokens and make revocation less effective as a security control.
There is no hard upper limit enforced by Hearth — operators are responsible for choosing a
value appropriate for their threat model.

```yaml
auth:
  session_ttl: "8h"       # reasonable default for enterprise SaaS

realms:
  internal-tools:
    session_ttl: "4h"     # tighter for admin interfaces
  customer-portal:
    session_ttl: "30d"    # maximum recommended for consumer contexts
```

### Immediate session revocation when disabling a user

When an admin disables a user account , Hearth
**immediately revokes all active sessions** for that user. Hearth then refuses the access and
refresh tokens of those sessions. An API that checks tokens itself, without asking Hearth, accepts
an access token until it expires (`access_token_ttl`, default 15 minutes).

This means disabling a user in the admin UI or via `PATCH /admin/users/{id}` with
`{"status": "USER_STATUS_DISABLED"}` is an
effective and fast off-boarding control — you do not need to wait for token expiry or
manually revoke sessions separately.

### Access and refresh token TTLs

Refresh tokens can extend session validity beyond the access token TTL. Ensure
`refresh_token_ttl` is set intentionally and is not longer than your `session_ttl`.

```yaml
token:
  access_token_ttl: "15m"    # short-lived, minimises exposure window
  refresh_token_ttl: "8h"    # drives actual session length
auth:
  session_ttl: "8h"
```

---

## SAML 2.0

### Algorithm suite

Hearth's SAML implementation locks the algorithm suite to **Exclusive C14N 1.0 +
SHA-256 digests + RSA-SHA256 signatures**. SHA-1 digests and RSA-SHA1 signatures are
rejected unconditionally — algorithm downgrade is a common SAML attack vector.

### Security enforcement behaviors

The following behaviors are enforced unconditionally and cannot be disabled via configuration:

- **Hearth is a SAML service provider only.** It does not act as a SAML IdP (removed in
  3.0.0), so it signs no assertions and serves no SSO endpoint that could become a signing
  oracle. The Assertion Consumer Service accepts the HTTP-POST binding only; Hearth receives
  no DEFLATE-compressed HTTP-Redirect payloads.

- **The identity comes only from signed bytes.** Hearth reads the subject and the attributes
  from exactly the bytes that the identity provider's signature covers. A signature block with
  comments, processing instructions or unexpected elements is refused.

- **Audience/destination validated against `onboarding.base_url`.** When `onboarding.base_url`
  is set in `hearth.yaml`, SAML assertion audience and destination are validated against that
  trusted origin, not the request `Host` header. This prevents a request-spoofing bypass where
  an attacker supplies a crafted `Host` header matching an audience they control.

- **`Conditions/NotOnOrAfter` is required.** SAML assertions without a `NotOnOrAfter` upper
  bound are rejected. An assertion with no expiry is replayable indefinitely.

- **`want_assertions_signed` is enforced per connector.** When a SAML provider is configured
  with `want_assertions_signed: true` in `hearth.yaml`, the ACS rejects inbound assertions that
  are not individually signed. This setting was previously parsed but had no effect.

### Attestation limitations

Hearth takes the attestation formats `none` (unless the realm sets `allow_none: false`),
`packed` and `fido-u2f`. It refuses `tpm`, `android-key`, `apple` and all others.

For `packed` and `fido-u2f` with a certificate, Hearth checks that:

- the key of the certificate signed this registration;
- the certificate has the form of an authenticator certificate (`packed`), and names the same
  model (AAGUID) as the authenticator when it names one.

Hearth does **not** check who issued the certificate, nor whether it has expired. It has no list of trusted makers and does
not use the FIDO Metadata Service. Anyone can make such a certificate, so software can claim to
be any model.

**What `allow_none: false` and `aaguid_allowlist` give you:** they keep honest users on the kind
of authenticator that you hand out. They do not stop a user who wants to get around the rule.

**Impact:** Hearth cannot enforce "only hardware authenticators from certified vendors"
policies. If your threat model requires attestation-level authenticator verification
(e.g., FIPS 140-3 Level 2 hardware requirement), Hearth's current WebAuthn implementation
is not a fit.

### SAML ACS URL validation

Hearth receives no `AuthnRequest` messages: it sends them, and each one names the realm's own ACS
URL. An answer whose `Destination` or `Recipient` is another address is refused. At the IdP,
register exactly the ACS URL from the SP metadata, without wildcards.

---

## Secrets Management

### Host key

The host key (`HEARTH_MASTER_KEY`) encrypts the Key Encryption Keys (KEKs) held in
`hearth.keys` at rest. It is the most sensitive secret in a Hearth deployment. One
KEK wraps the data keys of all files of every realm.

> **Production requirement:** In production mode (any startup without `--dev`), the host key
> comes from `HEARTH_MASTER_KEY` **only**. Hearth **refuses to start** when the variable is
> unset, and it never reads a `hearth.host_key` file from the data directory — a plaintext key
> stored beside the ciphertext it protects would defeat encryption at rest, so such a file is
> ignored (the startup error says so). Generating and reading `hearth.host_key` happens only
> under `--dev`. This is intentional fail-closed security behavior.

- **Never commit the host key to version control.**
- Store it in a secrets manager (HashiCorp Vault, AWS Secrets Manager, GCP Secret Manager).
- Inject it at runtime via the `HEARTH_MASTER_KEY` environment variable.
- Do not leave a `hearth.host_key` file in a production data directory. Production ignores it,
  and it is a plaintext key on the same disk as the data.
- [Rotate it](./config-migration.md#host-key-master-key-rotation) after a leak. Hearth then makes a new KEK and writes the
  files of the store again under it.

### OAuth client secrets

OAuth client secrets are never stored in plaintext. How they are hashed depends on who chose them:

- **Hearth-generated** secrets (`POST /register`, the console's new-application form, *Regenerate
  secret*) are 32 bytes from the OS CSPRNG and are stored as an unsalted SHA-256 digest
  (`$hearth-sha256$v=1$…`). Against a 256-bit random preimage a single SHA-256 is already
  infeasible to invert, so a slow KDF adds nothing — and it would make every authenticated
  introspection cost a full Argon2id run. Verification is one SHA-256 plus a constant-time compare.
- **Caller-chosen** secrets (`hearth.yaml` `applications[].client_secret`, migration import) may be low-entropy, so they are stored as
  Argon2id hashes, like passwords. Secrets stored before the SHA-256 format existed are Argon2id
  too and keep verifying. They are never re-hashed automatically — Hearth cannot tell from the hash
  whether the secret was random. Regenerate the secret to move a client that is not in
  `hearth.yaml` onto the fast format. A secret in `hearth.yaml` changes only there: use a long
  random value, for example from `openssl rand -base64 32`.
  After such a secret has verified once, Hearth keeps a keyed digest of it in memory (never on disk,
  under a random key made at each start), so the next requests with it skip Argon2id. A changed
  secret is checked anew. A wrong secret for such a client always takes the slow path, which reveals
  that the client exists to anyone timing the endpoint.

**The remaining Argon2id cost is an amplification vector, bounded by the KDF gate.** Anyone who
knows an Argon2id-hashed client's `client_id` can make the server run one Argon2id verification
per request by presenting any secret at `/token`, `/as/par`, `/introspect`, `/revoke` or
`/device_authorization` (or their `/realms/{realm}/…` twins). Client ids are not secret: they
travel in browser authorization requests, and a `hearth.yaml` application's id is a UUID v5 that
anyone can compute from the realm and the application key. Every such verification therefore runs
behind the same process-wide admission gate as password hashing
(`security.password.kdf.max_in_flight`), on its own threads; when the gate is saturated the
request is shed with `503` and `Retry-After`, exactly like a login. The gate
caps the CPU and memory this can consume, but under such a flood legitimate Argon2id clients and
password logins share the shed; a client whose secret has verified since the last start does not
touch the gate. Rotate legacy clients that are not in `hearth.yaml` to Hearth-generated secrets
(*Regenerate secret* on the client's page in the admin console), after which their verification is
one SHA-256, never touches the gate, and cannot be used this way. An unknown or
public `client_id` presenting a secret costs one SHA-256.

Treat client secrets like passwords:
- If you must supply your own, generate at least 32 bytes of cryptographically random material.
- Rotate them immediately if compromised. A client has one secret: the old one stops working as
  soon as the new one is made, so give the application its new secret in the same step.

### Device fingerprint HMAC secret (removed)

Adaptive MFA and device fingerprinting were removed in Hearth 3.0.0, so there is no
fingerprint secret to manage. MFA is a plain per-realm policy (`mfa_required`).

### SCIM bearer tokens

SCIM bearer tokens are SHA-256 hashed before storage and compared in constant time. Generate
them with at least 32 bytes of cryptographic randomness.

### Webhook signing secrets

Webhook signing secrets are HMAC-SHA256 keys. Generate at least 32 bytes of randomness.
The admin API never shows a secret again: keep your own copy where the receiver reads it.
Verify the signature of every incoming webhook delivery. `X-Hearth-Signature` also covers the time of
sending, so a receiver can refuse old copies: [Refuse old messages](./webhooks.mdx#refuse-old-messages).

---

## TLS Configuration

Hearth uses `rustls` 0.23 and supports TLS 1.2 and TLS 1.3. TLS 1.0 and 1.1 are not
supported.

On TLS 1.3, Hearth prefers the key exchange X25519MLKEM768. It keeps a connection that somebody
records today secret when quantum computers can break the older key exchanges. This covers the
HTTPS listener, the links between cluster nodes, and calls to other services. A client without
support uses X25519 or P-256 as before. If a proxy ends TLS in front of Hearth, the proxy decides
which key exchange browsers get. Tokens and certificates still use the older signatures.

- **Terminate TLS at Hearth, not a reverse proxy**, unless you have a specific reason to use
  a proxy. Terminating at the proxy creates a plaintext hop between proxy and Hearth.
- Point `server.tls_cert_path` and `server.tls_key_path` at your certificate and key files.
- Hearth supports hot-reload of TLS certificates without dropping existing connections.

### HSTS (HTTP Strict Transport Security)

Hearth emits, on every `/ui/*` response:

```
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

in exactly two situations:

| Deployment | HSTS emitted? |
|---|---|
| TLS terminated **at Hearth** (`server.tls_cert_path` set) | Yes, on every response. |
| TLS terminated **at a proxy**, with `server.trust_forwarded_proto: true` and a non-empty `server.trusted_proxies` | Yes, on requests the proxy marks `X-Forwarded-Proto: https`. |
| TLS terminated **at a proxy**, `trust_forwarded_proto` unset | **No.** Hearth sees only plaintext and cannot tell that the browser used HTTPS. Set the header at the proxy. |

The third row is the trap. Hearth behind a TLS-terminating reverse proxy sees a plaintext
hop and has no way to know the browser's scheme unless the proxy tells it. If you do not
set `trust_forwarded_proto`, **HSTS is your proxy's job** — add it there:

```nginx
# nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
```

```yaml
# Envoy
route_config:
  response_headers_to_add:
    - header:
        key: Strict-Transport-Security
        value: "max-age=31536000; includeSubDomains; preload"
```

Read the `preload` warning below before you add either one.

This enforces HTTPS for one year on the domain and all subdomains, and includes the
`preload` directive. **The `preload` directive opts your domain into browser HSTS preload
lists** (maintained by Chrome, Firefox, Safari, etc.). Once submitted and accepted,
browsers will refuse plain HTTP connections to your domain even on first visit — this
cannot be undone quickly (removal from preload lists takes months to propagate).

**Operator actions required before enabling TLS (or before adding the header at your proxy):**

1. Confirm that _all_ subdomains of your Hearth domain can serve HTTPS. The `includeSubDomains`
   directive means `*.auth.example.com` is also covered.
2. If you are not ready to submit to HSTS preload lists, do not publicly advertise the domain
   yet, or use a subdomain isolated from your main domain.
3. If you later need to remove the preload protection, submit a removal request at
   [hstspreload.org](https://hstspreload.org) — expect several months for full propagation.

---

## Dependency Vulnerability Scanning

Hearth ships with `deny.toml` which enforces `cargo deny` checks in CI. All CVE exceptions are
documented with justification. Known exceptions:

| Advisory | Crate | Justification |
|---|---|---|
| RUSTSEC-2023-0071 | `rsa` | Marvin Attack affects decrypt path only; Hearth uses `rsa` only for key generation and PKCS#8 serialization — no decryption. |

Additionally, Dependabot is configured to automatically detect and open PRs for
newly disclosed vulnerabilities in dependencies.

---

## Rate Limiting

Hearth enforces multiple rate-limit tiers out of the box. All thresholds are tunable under
[`security.rate_limiting`](configuration-reference.md#securityrate_limiting) in `hearth.yaml`
and per-realm under `realms.<name>.auth.rate_limit`.

### Per-IP login rate limit

Blocks credential-stuffing and distributed brute-force attacks by IP address.

| Config key | Default | Effect |
|---|---|---|
| `login_per_ip.max_attempts` | `10` | Failed login attempts before IP is blocked |
| `login_per_ip.window_seconds` | `60` | Sliding window length in seconds |

After the window closes, the IP is released automatically. The counts are stored in the WAL and
restored at startup, so a restart does not clear them. In a cluster each node has its own count.

> **TLS connections:** when Hearth terminates TLS directly (no reverse proxy), the real client
> IP is correctly extracted from the TCP connection and attributed to the rate limiter (HEA-2164).
> Releases before this fix collapsed all TLS-sourced requests into a single global bucket,
> making per-IP limits ineffective on the TLS listener.

### Per-account lockout

Blocks sustained per-account password attacks.

| Config key | Default | Effect |
|---|---|---|
| `login_per_account.max_failures` | `5` | Consecutive failures before account is locked |
| `login_per_account.lockout_seconds` | `300` | Lockout duration (5 min default) |

When the lockout ends, the count starts again from zero. A successful login or a new password also
clears it. An administrator can clear it with `PATCH /admin/users/{id}` and
`{"status": "USER_STATUS_ACTIVE"}`.
In a cluster each node has its own count, so three nodes with the default allow up to 15 wrong
passwords. A new password or an administrator's unlock clears the count on the node that answers.

Second factors are stricter. After 5 wrong codes the second factor is locked for 5 minutes, and
when that ends, one more wrong code locks it again. The count goes back to zero only after a right
code, or when an administrator sets the user to active through the admin API. All nodes of a
cluster share this count.

This limiter **persists across restarts** — the lockout state is WAL-persisted and restored at
startup.

The lockout does not apply to the sign-in form in a browser from which the user signed in before. That
browser holds a device cookie, `__Host-hearth_device_<realm-id>` (`Secure`, `HttpOnly`, 90 days), so
another person's wrong passwords do not keep the user out. The cookie gives no access by itself. After 5
wrong passwords, however slowly they come, a node ignores the cookie until it expires. After a password
change the lockout applies again until the next completed sign-in. The per-IP limit always applies. Hearth does not end the cookie at sign-out. On shared computers, or if you
want the lockout to hold for every browser, turn the cookies off with
[`security.device_cookies.enabled: false`](configuration-reference.md#securitydevice_cookies-a-53).

### Sign-in during a login flood

When more password sign-ins arrive than the node can hash, attempts with a device cookie go first and
other attempts can get `503`. If you configure a CAPTCHA provider (`security.captcha`), other attempts
get a CAPTCHA before they take hashing capacity
([`kdf_pressure`](configuration-reference.md#securitycaptchakdf_pressure-a-54)). All realms on a node
share its hashing capacity, so a flood on one realm switches this CAPTCHA on for every realm on the node.

### First sign-in of an account that you made

An account that you make or import with a password belongs to its owner only when nobody else can use that password first. Hearth asks for a code sent to the address of the account before somebody who proved only a password sets up the first TOTP or passkey. This needs a mail transport that delivers.

With `email.transport: log` there is no such code: whoever signs in first with the password sets up the second factor, and the account is theirs. On such a server, give every account its own random password, tell only the owner, and let the owner sign in at once. With mail, send a [password email](./admin-api.md#send-a-password-email) instead of choosing a password.

The code protects the set-up, not the session. In a realm with `mfa_required: false`, the password alone still signs in.

### Admin API rate limit

| Config key | Default | Effect |
|---|---|---|
| `admin_per_minute` | `100` | Requests/minute per admin user |

Requests beyond the cap receive `429 Too Many Requests`. Set to `0` to disable (logs a `WARN`
at startup and emits `hearth_rate_limiters_disabled{reason="config_zero"} 1`; never set `0`
on a production bind).

### Token endpoint rate limit

| Config key | Default | Effect |
|---|---|---|
| `token_per_minute` | `200` | Requests/minute at `/token`, `/as/par`, `/introspect`, `/revoke` and `/device_authorization` (and their realm twins). A request that a confidential client completes counts against that client, from whatever address it comes. Every other request (a public client, a wrong secret, an unknown `client_id`, a failed grant) counts against its source address (IPv6 per /64), so nobody can use up the limit of a client by naming it. Behind a proxy, set `server.trusted_proxies` before you upgrade: without it every request comes from the address of the proxy, and a stranger who sends `token_per_minute` junk requests in a minute makes Hearth answer every app of the realm with `429`. `/as/par` counts against a separate bucket of the same size |

Applies to token issuance, introspection, and device-authorization requests. Same zero-warning
behaviour as `admin_per_minute`.

### Registration rate limit

| Config key | Default | Effect |
|---|---|---|
| `registration_per_hour` | `10` | Registrations per hour from one source address (IPv6 per /64), over all realms |

Behind a proxy, set `server.trusted_proxies`, or everybody shares one count. Raise the limit when many
people register from one office address. `0` disables it and logs a `WARN` at startup.

### Rate-limit durability across restarts

| Limiter | Restart-safe? |
|---|---|
| Per-account lockout (`login_per_account`) | **Yes** — WAL-persisted |
| Per-IP login flood (`login_per_ip`) | **Yes** — WAL-persisted |
| Wrong passwords per device cookie (`device_cookies`) | **No** — in-memory only |
| Magic-link / password-reset request rate | **Yes** — WAL-persisted |
| Self-registration rate, per email address | **Yes** — WAL-persisted |
| Registrations from one address (`registration_per_hour`) | **No** — in-memory only |
| Admin API and token endpoint (`admin_per_minute`, `token_per_minute`) | **No** — in-memory only |

An attacker who triggers or waits for a server restart can transiently bypass the in-memory
limiters immediately after startup. In high-threat environments, also limit the rate at a proxy.

---

## Webhook Egress Security

Hearth enforces several protections on webhook calls (event dispatcher and the admin webhook
test-ping), on back-channel logout notices, and on calls to identity providers:

- **SSRF guard with connect-time DNS validation.** Before connecting, Hearth validates the
  destination URL against a blocklist of private, link-local, and loopback address ranges
  (RFC 1918, `169.254.0.0/16`, `::1`, etc.). Critically, the DNS lookup that feeds
  `connect()` is the same lookup that is validated — there is no second lookup between the
  check and the connect. This closes the DNS-rebinding TOCTOU window where a hostname could
  resolve to a public address during the guard and then re-bind to a private address before
  the actual TCP connect. A private IPv4 address behind the standard NAT64 prefix `64:ff9b::/96` is
  refused too. Hearth cannot recognise a NAT64 gateway with a prefix of your own: block private
  addresses on that gateway.

- **HTTP redirects refused.** All four egress paths pin `max_redirects` to `0`. A `3xx`
  response cannot bounce the request to an internal target that was never validated.

- **HTTPS required.** Only `https://` destinations are accepted.

- **With `HTTPS_PROXY`, the proxy makes the connection.** Hearth still checks the destination before
  the call, but the check at connect time then looks at the address of the proxy. Block private
  addresses on the proxy too, or do not set the variable for Hearth.

- **The refusal does not say why.** Whoever enters an address that Hearth does not call gets the same
  answer for an unknown host and for a private address, so the answer does not map your network. The
  server log names the host and the address.

> **Operator note:** none of these protections can be switched off. For a **login provider** inside
> your own network, name that network under
> [`security.login_providers.allowed_networks`](./configuration-reference.md#securitylogin_providers),
> and name the smallest one that works. Loopback, link-local and cloud metadata addresses cannot be
> allowed. The setting does not count for webhooks and logout notices, because an administrator of a
> single realm can enter those addresses. If such a destination is inside your network (internal
> SIEM, intranet receiver), deploy a dedicated HTTPS relay at a public address that Hearth can reach,
> then forward from the relay.

---

## Audit Log Integrity

Hearth's audit log uses a per-realm HMAC-SHA256 hash chain for tamper evidence. A signed chain head (last hash + event count) is persisted atomically with every append and prune, so tail truncation — removing the newest events — is detected by `verify_integrity` in addition to internal reordering or deletion. The [retention setting](data-retention.md) deletes old events; that is no gap in the chain. Treat the audit log as security-critical data:
- Back it up independently of the main data store.
- Monitor for gaps or out-of-order entries.
- Do not delete audit log entries to cover tracks — the hash chain and signed chain head will reveal the deletion or truncation.
- Run `POST /admin/audit/verify` (with `X-Realm-ID`) periodically as an integrity check. It answers `200` with `{"ok": <bool>, "event_count": <n>}`: raise an alarm when `ok` is `false`. The server log then names the place.

---

## Auth-Boundary PR Review Checklist

Any PR that touches `src/protocol/http/admin.rs`, `src/protocol/http/admin/*.rs`, or the
auth helpers (`src/protocol/http/auth.rs`) is an
**auth-boundary PR** and must pass the following checks before merge.

### Automated backstops (enforced in CI)

| Check | Mechanism | Catches |
|---|---|---|
| `#[must_use]` on `extract_admin_auth` | Rust compiler + `clippy -D warnings` | Unbound calls (result dropped as statement) |
| `scripts/check-auth-discard.sh` | `filter` job, runs on every PR | `let _auth`, `let _ = auth-call(...)`, unbound calls |
| `make auth-discard-check` | `ci-local-fast` | Same as above, runs pre-push |

CI gate: the auth-discard lint runs inside the `filter` job, which feeds into
`required-summary`. A lint failure blocks merge.

### Manual review checklist

Reviewers MUST verify the following for every handler in scope:

- [ ] **Auth result is bound to a named variable**, e.g. `let auth = match extract_admin_auth(...)`.
      A `let _` or `let _auth` binding compiles but bypasses authorization — CI will catch
      these, but human review is the second line of defense.

- [ ] **`?` or explicit error-return is used** immediately after the auth call.
      The `Result` must be propagated so an auth failure returns an HTTP error
      rather than falling through to handler logic.

- [ ] **`scoped_realm(auth, path_realm_id)` is called** for any handler that accepts a
      `{realm_id}` path parameter. Plain `auth.realm_id` bypasses the cross-realm guard.
      See `src/protocol/http/admin.rs::scoped_realm` for the canonical pattern.

- [ ] **No new handler omits the auth call entirely.** Grep for `async fn` in scope
      and confirm every handler body contains at least one of:
      `extract_admin_auth` or an explicit `scoped_realm` call.

### Why this matters

The HEA-1629 audit found 11 REST handlers and 30+ gRPC handlers (the gRPC API was removed in 3.0.0) where the auth extractor
was called but its `Result` was either silently dropped or the handler continued even on
auth failure. This is Broken Object-Level Authorization (BOLA): an attacker in one realm
could read or mutate resources in another realm by supplying a different `{realm_id}` path
parameter. The `scoped_realm` accessor and the `#[must_use]` annotation were introduced to
make this class of mistake a compile error rather than a code review catch.

### No escape hatch

The lint has no suppression comment. A line that discards the auth result fails, with no exception.
