# Hearth — Operator PII Handling & Privacy Data Catalog

This document is the authoritative data catalog for Hearth operators: what identity
data the server stores, where it lives in the storage engine, how it is protected
at rest, which API surfaces expose it, and what Hearth explicitly does **not** store.

It satisfies the §15.2 compliance gate and provides the lawful-basis narrative
operators need when writing their own GDPR/CCPA privacy notices.

---

## 1. Data Categories and Storage Locations

All data is stored in the realm-scoped WAL/SST engine.  Every key is prefixed
with the owning `RealmId`, except signing keys which live in the **system realm**
(`RealmId::nil()`).  Key patterns use pseudo-BNF notation below.

### 1.1 User Records

| Category | Storage Key | Format | Notes |
|----------|-------------|--------|-------|
| Email address | `usr:email:{normalized_email}` | Normalized UTF-8 string (in the key itself) | Index maps email → `UserId` |
| Full user record | `usr:id:{user_uuid}` | JSON | Contains: `email`, `display_name`, `first_name`, `last_name`, `status`, `email_verified`, `attributes`, `created_at`, `updated_at` |
| Custom attributes | inside `usr:id:…` value | JSON map (`BTreeMap<String,String>`) | Operator-defined key/value pairs per realm |
| Search index outbox | `usr:srch:ob:{user_uuid_bytes}{nonce}` | empty | One entry per write that changes the email or display name; the search index merger deletes it, normally within 1 s |
| Search index forward entry | `usr:srch:fwd:{user_uuid_bytes}` | binary | The user's search document number and the set of lowercased 3-character windows (trigrams) of the email and display name. **Derived PII**: removed when the merger applies the user delete |
| Search index posting block | `usr:srch:p:{trigram}{bucket}` | binary | The document numbers of the users whose email or display name holds the trigram. The key holds one trigram, the value holds no name and no UUID |
| Search index document map | `usr:srch:doc:{doc_number}` | 16-byte user UUID | Maps a search document number to its user; removed with the forward entry |
| Search index merge counter | `usr:srch:gen` | 8-byte number | Goes up with every write of the search index merger, so that two mergers cannot overwrite each other; holds no user data |

### 1.2 Credentials

| Category | Storage Key | Format | Notes |
|----------|-------------|--------|-------|
| Hashed password | `cred:user:{user_uuid}` | JSON | `algorithm` (enum) + `hash` (PHC string) + `pepper_version` — **hash only; plaintext never stored** |
| Credential history | `cred:history:{user_uuid}` | JSON array of PHC strings | Previous hashes retained to prevent password reuse; hash only |

### 1.3 Sessions

| Category | Storage Key | Format | Notes |
|----------|-------------|--------|-------|
| Session record | `ses:id:{session_uuid}` | JSON | Contains: `user_id`, `realm_id`, `ip_address` (nullable), `user_agent_raw` (nullable), `device_label` (nullable), `idle_deadline`, `absolute_deadline` |
| Session user-index | `ses:user:{user_uuid}:{session_uuid}` | empty / TTL marker | Lookup index; no PII in value |
| Latest session of a user | `ses:latest:{user_uuid}` | session UUID | Written only in a realm with a session limit; deleted with the user |
| Live-session index | `ses:live:{session_uuid}` | empty | One entry per session that is not revoked; no PII |
| Session created-time index | `ses:ct:a:{created_time}{session_uuid}`, `ses:ct:d:{created_time}{session_uuid}` | empty | Two entries per session that is not revoked (oldest-first and newest-first order of the admin session list); the key holds the session creation time; no PII |

**Device cookie.** After a completed sign-in on the hosted pages, the browser gets the first-party
cookie `__Host-hearth_device_<realm-id>`. It is used only to protect sign-in: Hearth recognises a browser
from which this account signed in before. It holds a random number, the time of issue, a keyed hash (HMAC)
of the user's email address and a signature. It holds no readable email address or user id, and the server
stores no record of it; the node keeps the random number in memory only after wrong passwords. The browser
keeps the cookie for `security.device_cookies.ttl_days` (90 days), also after a sign-out. Name it in your
privacy notice, or turn it off with `security.device_cookies.enabled: false`.

### 1.4 MFA Secrets

| Category | Storage Key | Format | Notes |
|----------|-------------|--------|-------|
| TOTP secret + recovery codes | `mfa:totp:{user_uuid}` | JSON | Contains the TOTP shared secret, **encrypted** (AES-256-GCM), and recovery-code **hashes** (Argon2id); plaintext codes returned once at enrollment, never persisted |
| WebAuthn credential | `webauthn:cred:{user_uuid}:{credential_id_b64url}` | JSON | Credential ID, public key (COSE), counter, AAGUID, attestation statement, `rp_id`, `user_handle`, created_at |
| WebAuthn discoverable index | `webauthn:disc:{credential_id_b64url}` | JSON (`UserId`) | Maps credential ID → user; supports username-less assertion |
| Email OTP (in-flight) | `email:pending_otp:{nonce_hex}` | JSON | HMAC of recipient + code, expiry, attempt count; nonce is 128-bit CSPRNG; 10-min lifetime |
| Email OTP resend throttle | `email:resend_count:{suffix}` | count/expiry | Suffix is the first 8 hex chars of SHA-256 of the recipient — no plaintext address in the key; 15-min window |

### 1.5 OAuth / OIDC Artifacts

| Category | Storage Key | Format | Notes |
|----------|-------------|--------|-------|
| OAuth client registration | `oauth:client:{client_uuid}` | JSON | `client_name`, `redirect_uris`, `client_secret_hash` (SHA-256 for Hearth-generated secrets, Argon2id for caller-chosen ones; plaintext never stored), grant types, allowed scopes |
| Authorization code | `oauth:code:{sha256_hex_of_code}` | JSON | Plaintext code never stored; key is SHA-256 of the code issued to the client |
| Refresh token (grant family) | `oauth:family:{family_id}` | JSON | `current_refresh_hash` (SHA-256 of current token) + `session_id`; plaintext refresh token never stored |
| OAuth consent | `oauth:consent:{user_uuid}:{client_uuid}:{org_uuid or _realm}:{resource_uri or _default}` | JSON | Granted scopes, what they disclose (permission names, `claim@target` pairs), the granting user's ID and the surface (`web` or `device`); no claim values, no raw credentials |
| Device code | `oauth:device:{device_code_hash}` | JSON | Hash of device code |
| Single-use redemption marker | `consumed:{kind}:{id_or_sha256}` | TTL marker | Records that a redeem-once artifact was spent — kinds `par`, `code`, `device`, `magic`, `reset`, `verify`, `refresh`, `saml-state`, `fed-state`, `fed-confirm`, `pending-auth`, `approval`, `txn`, `otp`. The key carries a public id (`request_uri` id, approval-request id, `jti`, OTP nonce) or the SHA-256 of a secret token, never a plaintext token. Swept after the artifact's own expiry plus 60 s |
| Revoked JTI blocklist | `oauth:revjti:{jti}` | TTL marker | For sessionless client-credentials revocation; no PII in value |
| In-flight auth request | `oauth:pending_auth:{ticket_uuid}` | JSON | 10-min TTL; contains authorization parameters |

### 1.6 One-Time Tokens (All Hash-Only)

| Category | Storage Key | Notes |
|----------|-------------|-------|
| Email verification | `email:verify:{sha256_hex}` | SHA-256 of plaintext token |
| Email-change pending | `email:change:{sha256_hex}` | SHA-256 of plaintext token |
| Password reset | `rst:token:{sha256_hex}` | SHA-256 of plaintext token |
| Magic link | `magic:link:{sha256_hex}` | SHA-256 of plaintext token. Removed by the cleanup after it expired |
| Newest magic link of an address | `magic:newest:{sha256_of_email}` | Hash of the newest link; an older link of the address no longer signs in. Removed by the cleanup after that link expired |

The cleanup removes each row after the link expired, and the deletion of the
user removes the user's rows at once.  In every case, only the hash is persisted.  The plaintext token is returned to
the user once via email, then discarded.

### 1.7 Organizations and Memberships

| Category | Storage Key | Format | Notes |
|----------|-------------|--------|-------|
| Organization record | `org:id:{org_uuid}` | JSON | Name, slug, description, status, config |
| Membership (org→user) | `orgm:org:{org_uuid}:user:{user_uuid}` | JSON | Role, `invited_by`, `joined_at` |
| Membership (user→org) | `orgm:user:{user_uuid}:org:{org_uuid}` | JSON | Bidirectional index for O(1) lookups |
| Invitation | `orgi:id:{inv_uuid}` | JSON | **Invitee email address** (PII), `token_hash` (SHA-256), org_id, status, expires_at. Removed by the cleanup 90 days after `expires_at` |
| Invitation token index | `orgi:token:{sha256_hex}` | JSON (`InvitationId`) | Hash-only; plaintext token delivered by email |
| Invitation email dedup | `orgi:org:{org_uuid}:email:{email}` | empty | Email appears in key for idempotency; no additional data |

### 1.8 Realm Signing Keys

| Category | Storage Key | Scope | Notes |
|----------|-------------|-------|-------|
| Active signing key (Ed25519) | `realm:key:{realm_uuid}` | **System realm** | PKCS#8 DER; protected by `ZeroizingPkcs8` in memory |
| Retiring signing keys | `realm:retiring:{realm_uuid}:{deadline}:{key_id}` | **System realm** | Grace-period keys kept for in-flight token validation. Removed by the cleanup after the deadline |
| RS256 ID-token signing key (RSA-3072) | `realm:idtoken_rsa:{realm_uuid}` | **System realm** | Present only once a client in the realm selected `id_token_signed_response_alg: RS256`; PKCS#8 DER, KEK-sealed at rest, zeroized in memory; signs ID tokens only |
| Retiring RS256 ID-token keys | `realm:idtoken_rsa_retiring:{realm_uuid}:{deadline}:{key_id}` | **System realm** | Grace-period keys kept so pre-rotation ID tokens keep verifying. Removed by the cleanup after the deadline |

Signing keys are **never realm-scoped** — they live in the system realm
(`RealmId::nil()`) and are inaccessible to tenant realm scans.

### 1.9 Audit Events

Stored as a hash chain (HMAC-SHA256) under `audit:evt:{timestamp}{seq}{event_uuid}` (see
[§6](#6-audit-log-data) for field details).

---

## 2. At-Rest Protection

### 2.1 What is Hashed

| Data | Algorithm | Notes |
|------|-----------|-------|
| Passwords | Argon2id, 19 MiB memory, 2 iterations, 1 parallelism | OWASP 2023 parameters; stored in PHC format |
| Passwords (Bcrypt import) | Bcrypt (`$2y$`/`$2b$`) | Verify-only; upgraded to Argon2id at the next sign-in with the password |
| Passwords (Keycloak import) | PBKDF2-HMAC-SHA256 | Verify-only; upgraded to Argon2id at the next sign-in with the password |
| OAuth client secrets (Hearth-generated) | SHA-256 | 256-bit CSPRNG secret; stored as `$hearth-sha256$v=1$…`. Used by DCR (`POST /register`), the console, and secret regeneration |
| OAuth client secrets (caller-chosen) | Argon2id | Same parameters as passwords. `hearth.yaml`, migration import, and any secret stored before the SHA-256 format existed |
| TOTP recovery codes | Argon2id | Plaintext returned once at enrollment |
| Refresh tokens | SHA-256 | Stored as `current_refresh_hash` inside grant family |
| Authorization codes | SHA-256 | Key = `oauth:code:{sha256}` |
| One-time tokens (verify, reset, magic) | SHA-256 | Keys only; no value stored |
| Invitation tokens | SHA-256 | `token_hash` field in `Invitation` record |

All hash comparisons use constant-time equality (`subtle::ConstantTimeEq`).

### 2.2 What is Encrypted

Hearth encrypts its WAL and SST files with AES-256-GCM. Each file has its own
data key. A key-encryption key (KEK) in `hearth.keys` wraps the data keys, and
`HEARTH_MASTER_KEY` encrypts that file. So a copy of the data directory is
unreadable without the master key. One KEK covers all realms
([Security Model](security-model.md)). Some secrets are encrypted a second time
inside the store: signing keys with `HEARTH_KEK`, and TOTP secrets with a key of
the realm.

### 2.3 What is Plaintext Inside the Encrypted Store

The server and anyone who holds the master key can read these values.

| Data | Location | Rationale |
|------|----------|-----------|
| Email address | `usr:id:…` value and `usr:email:…` key | Required for login lookup; must be readable |
| Display name, first/last name | `usr:id:…` | Required for ID token claims |
| Session IP address and user-agent | `ses:id:…` | Required for session management UI and audit |
| WebAuthn public key | `webauthn:cred:…` | Public key by definition; required for assertion verification |
| Organization name, slug | `org:id:…` | Non-sensitive metadata |
| Invitee email | `orgi:id:…` | Required to match against arriving users |

### 2.4 Zeroize-on-Drop for In-Memory Sensitive Types

The following types implement `Zeroize`/`ZeroizeOnDrop` and will overwrite
their memory when dropped.  They do **not** implement `Debug`, `Display`, or
`Serialize` in ways that reveal their contents.

| Type | Sensitive data protected |
|------|--------------------------|
| `CleartextPassword` | Raw password bytes during hashing |
| `PepperKey` | Server-side HMAC-SHA256 pepper bytes |
| `TotpSecret` | TOTP shared secret bytes during provisioning/verification |
| `ZeroizingPkcs8` (inside `SigningKey`) | Ed25519 PKCS#8 DER signing key material |
| `IdpClientSecret` | IdP OAuth client secret for federation |
| `ApiKey` (email transport) | SendGrid / Postmark / Mailgun API keys |

---

## 3. Access Controls

All admin endpoints require two headers: `X-Realm-ID` with the UUID of the
realm, and `Authorization: Bearer <token>` with an access token of that realm.
The user of the token must hold an admin permission that covers the endpoint:
`hearth.admin`, or a narrower one such as `hearth.users.admin`. The operators of the system
realm read tenant data in the admin console, where each page checks their rights.

### 3.1 User PII Endpoints

| Endpoint | PII Exposed | Auth Required |
|----------|-------------|---------------|
| `GET /admin/users` | `email`, name fields, `status`, `created_at` of each user | Admin bearer token |
| `GET /admin/users/export` | All users of the realm in one answer | Admin bearer token with `hearth.export` |
| `GET /admin/users/{id}` | One user record with name fields and `attributes` | Admin bearer token |
| `POST /admin/users` | Accepts email and names | Admin bearer token |
| `PATCH /admin/users/{id}` | Updates user fields | Admin bearer token |
| `DELETE /admin/users/{id}` | Triggers deletion + 90-day email tombstone (see §5) | Admin bearer token |
| `GET /admin/users/{id}/sessions` | Session list including `ip_address` and `device_label` | Admin bearer token |
| `DELETE /admin/sessions/{id}` | Session revocation | Admin bearer token |
| `POST /admin/users/{id}/password-email` | Sends a link to set or reset the password | Admin bearer token |

No endpoint returns a password hash.

### 3.2 Organization and Invitation Endpoints

| Endpoint | PII Exposed | Auth Required |
|----------|-------------|---------------|
| `GET /admin/organizations` | Organization names, slugs | Admin bearer token |
| `/ui/admin/realms/{realm}/organizations/{id}` | Members and invitations with their **email addresses** | Admin console session |

### 3.3 Authenticated User Self-Service Endpoints

| Endpoint | PII Exposed | Auth Required |
|----------|-------------|---------------|
| `GET /realms/{realm}/userinfo` | The claims of the caller that the scopes of the token release | Access token |
| `GET /realms/{realm}/v1/me/permissions` | Caller's own RBAC permissions | Access token |
| `/ui/account` | Caller's own profile | Browser session |
| `/ui/account/sessions` | Caller's own session list | Browser session |

### 3.4 Audit Log Endpoints

| Endpoint | PII Exposed | Auth Required |
|----------|-------------|---------------|
| `GET /admin/audit` | `actor` (user ID), `resource_id`, `metadata` (may include IP — see §6) | Admin bearer token |

---

## 4. What Hearth Does NOT Store

| Item | Notes |
|------|-------|
| Plaintext passwords | Never written to WAL, logs, or any in-process data structure that outlives the hashing operation |
| Plaintext OAuth / OIDC tokens | Access tokens are signed JWTs; refresh tokens, auth codes, and one-time tokens stored as SHA-256 hashes only |
| Plaintext TOTP recovery codes | Returned once at enrollment, then discarded; only Argon2id hashes stored |
| Plaintext invitation tokens | SHA-256 hash stored; plaintext delivered by email only |
| Signing key material outside the system realm | Signing keys are scoped exclusively to the system realm WAL; tenant realm scans cannot reach them |
| Secrets in log output | `tracing` instrumentation is explicitly forbidden from logging passwords, tokens, keys, or PII at any log level |

---

## 5. 90-Day Email Tombstone (A-20)

When a user account is deleted (`DELETE /admin/users/{id}` or
equivalent), Hearth writes a **`StoredEmailReservation`** record:

```
Key:   email:reserved:{normalized_email}
Value: { "reserved_at_micros": <timestamp>, "user_id": "..." }   (user_id only after a change of the address)
```

The reservation holds for **90 days**.  During this window, any attempt to
register a new account with the same email address is rejected.

The same record is written for the old address when a user's address changes,
whoever changes it. It then holds the ID of the user, who is the only one that
can take the address back within the 90 days. After that time another account
can take the address. The record of a user who still exists is not removed by
the cleanup: it stays until another account takes the address, or until the user
is deleted. A start needs it to know a user from `seed_users` under the new
address. Deleting the user removes the ID and starts the 90 days again.

Deleting a user also withdraws the open invitations to that address (audited as
`InvitationRevoked`). Invitations that the user sent to other people stay valid.

### Purpose (Abuse Prevention)

The tombstone exists to prevent account-cycling abuse:

- An adversary registers, sends abuse, deletes, and immediately re-registers
  the same email to avoid blocklists.
- The 90-day hold closes this window and preserves the audit trail linking
  historical events to the deleted identity.

### Lawful Basis Options for Operators

Operators running Hearth in GDPR- or CCPA-regulated contexts MUST document a
lawful basis for retaining the deleted user's email address for up to 90 days.
Common choices:

| Basis | When appropriate |
|-------|-----------------|
| **Legitimate interests** (GDPR Art. 6(1)(f)) | Fraud and abuse prevention; re-registration attack mitigation; data integrity during legal hold periods |
| **Legal obligation** (GDPR Art. 6(1)(c)) | Where applicable law requires audit retention for a defined period |
| **Compliance with a contractual obligation** | Where ToS or an applicable contract requires post-deletion processing |

Operators SHOULD disclose the tombstone retention in their privacy notice:
> "When you delete your account, we retain a pseudonymised record of your
> registered email address for up to 90 days for fraud and abuse prevention
> purposes. This record cannot be used to contact you or to restore your
> account."

After the 90 days, the background cleanup deletes the record of a deleted user.
The next full compaction then drops the deleted data from the files.

### Behavior on Realm Deletion

When a realm is deleted (`DELETE /admin/realms/{id}` or `hearth realm delete`),
the cascade sweep **explicitly purges `email:reserved:` keys** along with the
users, sessions, credentials, and OAuth artifacts.  No email tombstone survives
a realm deletion — the residual PII lifetime is bounded by the realm's
lifetime, not by the 90-day window.

The sweep is a sequence of durable writes, not one atomic transaction.  A crash
part-way through leaves the realm in `DeletingInProgress` with some rows still
present; repeating the delete completes it.  "Zero residual" is the state after
the cascade **completes**, not an invariant that holds at every instant during
it.

Operators performing a full tenant offboard (realm deletion) can therefore
assert **zero email-address residual** once the cascade completes.  Three tests
codify this against the realm's whole key space rather than a list of named
prefixes: `delete_user_leaves_no_key_naming_the_user` and
`delete_realm_leaves_no_residual_pii` (in `tests/users.rs`), and
`simulation_crash_mid_cascade_record_intact` (in the `hearth-simulation`
crate), which crashes mid-cascade and requires the retry to converge.

### Related Tombstones (Non-PII)

Two other post-delete reservation records exist and are handled symmetrically:

| Key prefix | Written by | Content | Cleaned by |
|------------|-----------|---------|-----------|
| `slug:org:{realm}:{slug}` | `delete_organization` | Org slug string (A-5 cooldown) | Cleanup after the cooldown, `delete_realm` cascade |
| `slug:realm:{slug}` | `delete_realm` | Realm name string (A-5 cooldown) | Cleanup after the cooldown (system realm) |

Slug reservations contain no plaintext
PII and do not require a separate lawful basis.  They are documented here for
completeness so operators can verify storage cleanliness via prefix scans.

---

## 6. Audit Log Data

### 6.1 AuditEvent Schema

```
{
  "id":              UUID,
  "realm_id":        UUID,
  "actor":           String,   // user ID or "system" — PII (user identifier)
  "action":          String,   // AuditAction enum variant (see §6.2)
  "resource_type":   String,   // e.g. "user", "session", "realm", "org"
  "resource_id":     String,   // UUID of the affected entity — PII (target identifier)
  "timestamp":       i64,      // Unix microseconds
  "metadata":        Object?,  // free-form JSON — see §6.3
  "integrity_hash":  String    // HMAC-SHA256 chain link
}
```

The audit log forms a **hash chain**: each event's `integrity_hash` is
`HMAC-SHA256(realm_audit_key, prev_hash || event_payload)`, seeded from
`"genesis"` per realm. Each realm has its own key.
This makes tampering detectable.

**Default retention:** 90 days (configurable via `realms.<name>.audit.retention_days` in
`hearth.yaml`; see [`auditing.md`](auditing.md)).  Pruning deletes the oldest events
and stores a new start of the chain, so the kept events still verify.

### 6.2 AuditAction Variants

The following action types are recorded.  PII-sensitive actions are marked **★**.

| Category | Action | PII in record |
|----------|--------|--------------|
| Users | `UserCreated` ★ | `actor` = admin ID, `resource_id` = new user ID |
| | `UserUpdated` ★ | Same; `metadata` may include changed field names |
| | `UserDeleted` ★ | `resource_id` = deleted user ID |
| | `CredentialSet` ★ | `resource_id` = user ID; no credential data in metadata |
| | `EmailChangeInitiated/Confirmed` ★ | `resource_id` = user ID |
| | `InvitationCreated` ★ | `metadata` includes the invited `email` |
| Sign-ins | `LoginFailed/LoginLocked` ★ | `metadata` includes `ip` |
| | `IpLoginLimitExceeded` ★ | `metadata` and `resource_id` include the IP address |
| | `AbuseDetected` ★ | `metadata` can include `ip` and the typed `username` |
| Sessions | `SessionCreated` ★ | `resource_id` = session ID; `metadata` may include `ip` and `ua` |
| | `SessionRevoked` ★ | `resource_id` = session ID |
| | `SessionsRevoked` ★ | `metadata` = `{"user_id":"…","count":N,"trigger":"…"}` |
| | `SessionEvicted` | `metadata` = `{"user_id":"…","session_id":"…","reason":"…"}` |
| Tokens | `TokenIssued` ★ | `resource_id` = session ID; `metadata` may include `ip` and `ua`; no token material |
| | `TokenRefreshed` | `resource_id` = session ID |
| Realms | `RealmCreated/Updated/Deleted` | `resource_id` = realm ID |
| RBAC | `RoleAssigned/Revoked` ★ | `resource_id` = user ID; `metadata` = `{"role":"…"}` |
| | `GroupMemberAdded/Removed` ★ | `metadata` = `{"group_id":"…","member_id":"…"}` |
| | `GroupMemberRoleChanged` ★ | `metadata` = `{"previous_role":"…","new_role":"…"}` |
| OAuth | `ConsentGranted/Denied/Revoked` ★ | `resource_id` = user ID; `metadata` = `{"client_id":"…"}` |
| Federation | `FederationJitProvisioned` ★ | `resource_id` = new user ID |
| | `SamlLoginInitiated/Completed` | `resource_id` = session or ticket ID |
| | `SamlLoginFailed` ★ | `metadata` includes `ip` |
| Orgs | `OrgCreated/Updated/Deleted` | `resource_id` = org ID |

### 6.3 PII in the Metadata Field

`metadata` is a free-form `serde_json::Value`.  No automatic field-level
redaction is applied before storage.  The fields currently documented in the
codebase that may contain PII are:

| Metadata key | PII type | Appears in |
|--------------|----------|-----------|
| `ip` | IP address | `SessionCreated`, `TokenIssued`, `LoginFailed`, `LoginLocked`, `IpLoginLimitExceeded` (also in `resource_id`), `SamlLoginFailed`, `AbuseDetected` |
| `ua` | User agent of the browser or app | `SessionCreated`, `TokenIssued` |
| `username` | The name typed at the sign-in, often an email address | `AbuseDetected` |
| `email` | Email address | `InvitationCreated` |
| `user_id` | User identifier | `SessionsRevoked`, `SessionEvicted` |
| `session_id` | Session identifier | `SessionEvicted` |
| `member_id` | User identifier | `GroupMemberAdded/Removed/RoleChanged` |
| `object_id` | Entity identifier | Authz/RBAC events |
| `client_id` | OAuth client ID | Consent events |

Operators who need to redact specific fields before archival should implement
a post-processing pipeline on the audit query endpoint.  Hearth itself does not
redact metadata.

---

## 7. Summary Table

| Data item | Stored? | Form | Where |
|-----------|---------|------|-------|
| Email address | Yes | Plaintext (normalized) | `usr:id:…`, `usr:email:…` key |
| Password | Yes | Argon2id PHC hash | `cred:user:…` |
| Plaintext password | **No** | — | Discarded after hashing |
| TOTP secret | Yes | Encrypted (AES-256-GCM, key of the realm) | `mfa:totp:…` |
| TOTP recovery codes | Yes | Argon2id hashes | `mfa:totp:…` |
| WebAuthn public key | Yes | COSE JSON | `webauthn:cred:…` |
| Session token (JWT) | **No** | — | JWT verified by its signature and a lookup of the session record |
| Session record (IP, UA) | Yes | Plaintext JSON | `ses:id:…` |
| Device cookie | **No** (browser only) | Keyed hash of the email address, random number, time, signature | `__Host-hearth_device_…` cookie — 90 days |
| OAuth client secret | Yes | SHA-256 (Hearth-generated) or Argon2id (caller-chosen) hash | `oauth:client:…` |
| OAuth bearer / refresh tokens | **No** | — | Only SHA-256 hash of refresh stored |
| Auth codes, magic links, reset tokens | Yes (hash only) | SHA-256 | Key-addressed |
| Deleted-user email tombstone | Yes | Plaintext (in key) | `email:reserved:…` — 90 days |
| Audit events | Yes | JSON | `audit:evt:…` — configurable retention (default 90 days) |
| Org membership | Yes | JSON | `orgm:…` (bidirectional indexes) |
| Invitation email | Yes | Plaintext | `orgi:id:…`, `orgi:org:…` key |
| Realm signing key | Yes | PKCS#8 DER | System realm only; Zeroize-on-drop in memory |
| Plaintext tokens / secrets in logs | **No** | — | `tracing` policy prohibits PII at any level |

---

## 8. Related Documents

- [`docs/guides/auditing.md`](auditing.md) — Configuring audit log retention, querying events, integrity verification
- [`docs/guides/security-hardening.md`](security-hardening.md) — TLS, mTLS, cipher hardening, HTTP headers
- [`openspec/specs/abuse-prevention/spec.md`](https://github.com/hearth-auth/hearth/blob/main/openspec/specs/abuse-prevention/spec.md) — Rate limiting, credential-attack mitigations, abuse-prevention controls
- [`docs/dev/ARCHITECTURE.md`](https://github.com/hearth-auth/hearth/blob/main/docs/dev/ARCHITECTURE.md) — §15.2 approved crates; storage engine guarantees
- [`openspec/specs/rbac-model/spec.md`](https://github.com/hearth-auth/hearth/blob/main/openspec/specs/rbac-model/spec.md) — RBAC roles, permissions, JWT claims schema
- [`docs/guides/configuration-reference.md`](configuration-reference.md) — Full `hearth.yaml` reference including `realms.<name>.audit.retention_days` and `security.rate_limiting`
