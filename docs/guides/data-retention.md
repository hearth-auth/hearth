# Hearth — Data Retention Guide

**Audience:** operators with compliance obligations (SOC 2, ISO 27001, GDPR, HIPAA, CCPA).
**Goal:** Understand every data category Hearth stores, its default retention window, how to configure it, and the minimum-retention requirements your compliance framework may impose.

:::note[Related docs]
[Privacy Data Catalog](privacy.md) — storage locations and PII handling. [Audit Log Guide](auditing.md) — querying, exporting, and managing audit events. [Security Hardening](security-hardening.md) — at-rest encryption and key management.
:::

---

## Summary table

The background cleanup runs every 5 minutes, in every realm and in the system realm, and goes on until nothing expired is left. In a cluster the leader does it. The next full compaction then drops the deleted data from the files. Times without a setting are fixed.

| Data | Kept for | Setting | Deleted by |
|---|---|---|---|
| **Accounts** | | | |
| User records | Until deleted | — | Deletion of the user |
| Password hashes, password history, TOTP secrets, passkeys, consents, provider links | Lifetime of the user (TOTP and passkeys: or until removed) | — | Deletion of the user |
| Time of the last "Not now" on the [passkey page](configuration-reference.md#passkey-prompt-after-a-sign-in) (only with `passkey_prompt: "interval"`) | Lifetime of the user | — | Deletion of the user |
| Address of a deleted user (tombstone) | 90 days after the deletion | — | Cleanup |
| Former address of a user who still exists | Until another account takes it or the user is deleted | — | Deletion of the user |
| Sessions | 24 hours | `auth.session_ttl` | Cleanup |
| **Links and codes sent by mail** | | | |
| Magic link | 15 minutes | `realms.<name>.auth.token.magic_link_ttl` | Cleanup, deletion of the user |
| Password-reset link | 30 minutes | `realms.<name>.auth.token.password_reset_token_ttl` | Cleanup, deletion of the user |
| Set-password link of a new account | 72 hours | `realms.<name>.auth.token.set_password_token_ttl` | Cleanup, deletion of the user |
| Verification link, address-change link | 24 hours | — | Cleanup, deletion of the user |
| Sign-in code sent by mail, count of repeated mails | Lifetime of the code; one hour | — | Cleanup |
| **Tokens** | | | |
| Access tokens | Not stored | `token.access_token_ttl` | — |
| Refresh tokens (hash only) | 7 days | `token.refresh_token_ttl` | Cleanup |
| Authorization codes (hash only) | 10 minutes | `oidc.authorization_code_ttl` | Cleanup |
| Marks of a revoked token | Until the token expires | — | Cleanup |
| Marks of a used code, link, proof, assertion or sign-in step | Until the used thing is refused as expired | — | Cleanup |
| IDs of agent transactions (`txn_id`) | 24 hours after the transaction token expired. Until then, a second token for the same ID is refused; after that, the ID can be used again | — | Cleanup |
| Delegation grants, revoked ones too | Until the delegated token and the token it was made from have expired | — | Cleanup |
| The time when a user revoked an agent or application (one row for each pair) | Until the user is deleted | — | Deletion of the user |
| **Requests and invitations** | | | |
| Approval requests | 90 days after the decision, or after the expiry when nobody answered | — | Cleanup |
| The time of the last mail about a waiting approval (one row for each user) | 5 minutes | — | Cleanup, deletion of the user |
| Invitations (with the invited address) | 90 days after the expiry (7 days after they were sent) | — | Cleanup |
| **Other** | | | |
| Webhook deliveries | 30 days | — | Cleanup, deletion of the webhook |
| Reserved names of deleted organizations and realms | 30 days | `security.slug_cooldown_days` | Cleanup |
| Retired signing keys | Until the grace period of the rotation ends. The ID of the key stays, so that a restore cannot bring the key back | `grace_period_secs` of the rotation | Cleanup |
| Counters of failed attempts | While they count | — | Cleanup, on each node |
| Audit log | 90 days | `realms.<name>.audit.retention_days` | Daily prune |
| Audit log of the system realm | 90 days | `security.system_realm_audit_retention_days` | Daily prune |
| Audit log of a deleted realm | Not kept — export first | — | Deletion of the realm |

---

## 1. Audit log retention

### How it works

Every realm has an independent audit log protected by a hash chain (HMAC-SHA256 with a key per realm). Events older than the configured window are pruned automatically by a background maintenance job; manual pruning is also available.

### Default

`90` days. A value of `0` means unlimited — events are never automatically pruned.

### Reading and pruning

The retention, prune and events routes under `/ui/admin/api/` belong to the admin console. They take the
session of a signed-in operator, not a bearer token, and a `POST` also needs the console's
CSRF value in `X-CSRF-Token`. Copy both from the browser's cookies after you sign in:

```bash
SESSION="<value of the hearth_ui_session cookie>"
CSRF="<value of the hearth_ui_csrf cookie>"
```

`{realm}` is the realm's name. The period is set in `hearth.yaml`; the console and its API only read it.

**Read the current policy:**

```bash
curl https://auth.example.com/ui/admin/api/realms/{realm}/audit/config \
  -b "hearth_ui_session=$SESSION; hearth_ui_csrf=$CSRF"
# → { "retention_days": 90 }
```

**Set a custom retention window** in `hearth.yaml`, then restart or reload Hearth:

```yaml
realms:
  my-realm:
    audit:
      retention_days: 365   # 0 = never prune automatically
```

**Force an immediate prune** (delete events beyond the current window right now):

```bash
curl -X POST https://auth.example.com/ui/admin/api/realms/{realm}/audit/prune \
  -b "hearth_ui_session=$SESSION; hearth_ui_csrf=$CSRF" \
  -H "X-CSRF-Token: $CSRF"
# → { "deleted": 1432 }
```

**The system realm** holds the audit log of the operators. The daily prune covers it too. Its period is `security.system_realm_audit_retention_days`, `90` by default. In a cluster the leader prunes, and any node can become the leader, so the key must have the same value in the file of every node.

**A clock that is far ahead.** Hearth stores the time of its cleanup. If the clock is more than a day ahead of that time, at a start or while the server runs, Hearth deletes nothing by age until it has run for about a day, restarts included, and logs a warning with both times. This covers the daily prune, its row limit too, and the cleanup of expired rows. If the clock is wrong, correct it (NTP): the cleanup goes on at its next run and the prune with its next daily run. If the server was only switched off for long, do nothing.

### Compliance benchmarks

| Framework | Minimum audit log retention | With Hearth |
|---|---|---|
| SOC 2 Type II | 90 days | `retention_days: 90` *(default)* |
| ISO 27001 | 1 year | `retention_days: 365` |
| PCI DSS 4.0 | 1 year (12 months online) | `retention_days: 365` |
| Audit log of the operators | As above | The same number of days in `security.system_realm_audit_retention_days` |
| HIPAA | 6 years from date of creation | `retention_days: 0` + external archive |
| GDPR | No fixed minimum — retain only as long as necessary | Document your lawful basis in the privacy notice |

:::note[HIPAA]
6-year retention exceeds what is practical to store entirely in the Hearth engine. Implement a scheduled export to long-term cold storage (S3 Glacier, Azure Archive, etc.). See [Audit Log Guide → Exporting events](auditing.md#exporting-events) for the NDJSON export endpoint.
:::

---

## 2. Session retention

### How it works

A session record is written when a user authenticates. It can end at three times:

- **The expiry** — `auth.session_ttl` after the sign-in. Each token refresh moves it.
- **The idle timeout** — the session expires when it was not used for `auth.session_idle_timeout_secs`. Off by default.
- **The absolute timeout** — the session expires `auth.session_absolute_timeout_secs` after the sign-in, regardless of activity. Off by default.

Hearth refuses a session from the first of these times on. The background cleanup then deletes its record.

### Default

`24h` (`auth.session_ttl`), with no idle timeout and no absolute timeout.

### Configuring

In `hearth.yaml`:

```yaml
auth:
  session_ttl: "8h"       # shorten for high-security environments
  session_idle_timeout_secs: 1800      # 30 minutes without use
  session_absolute_timeout_secs: 43200 # 12 hours after the sign-in
```

Per-realm override:

```yaml
realms:
  acme-corp:
    session_ttl: "4h"
```

### Compliance implications

HIPAA §164.312(a)(2)(iii) requires automatic logoff after inactivity. Set `session_idle_timeout_secs` for this: without it, a session has no idle timeout. Set it and `session_ttl` to values that meet your organization's Minimum Necessary Access policy. 30-minute idle timeout is a common HIPAA-aligned default.

---

## 3. Token retention

### Access tokens

Access tokens are short-lived JWTs. They are **not stored** in Hearth. The server accepts them until they pass their `exp` claim, or until their session ends or the token is revoked. No background cleanup is needed.

| Config key | Default | Per-realm override |
|---|---|---|
| `token.access_token_ttl` | `"15m"` | `realms.<name>.auth.token.access_token_ttl` |

### Refresh tokens

Refresh tokens are stored as a SHA-256 hash of the current token in a grant family record (`oauth:family:{family_id}`). The plaintext refresh token is never persisted. On rotation, the old hash is replaced in place. Revocation does **not** delete the record — it sets `revoked = true`, because the row is what a later presentation of a rotated-out token is checked against; deleting it would turn a revoked grant into an unknown one. A background sweep removes grant families whose `expires_at` has elapsed, revoked or not.

| Config key | Default | Per-realm override |
|---|---|---|
| `token.refresh_token_ttl` | `"7d"` | `realms.<name>.auth.token.refresh_token_ttl` |

### Authorization codes

Authorization codes are stored as SHA-256 hashes and expire after a short window. The plaintext code is never persisted.

| Config key | Default |
|---|---|
| `oidc.authorization_code_ttl` | `"10m"` |

### Revoked JTI blocklist

When a client-credentials access token is explicitly revoked (via `POST /realms/{realm}/revoke`), its JTI claim is added to the revocation blocklist under `oauth:revjti:{jti}`. This record carries a TTL equal to the originating token's remaining lifetime. Once the token would have expired naturally, the background cleanup removes the entry. No operator action is required.

### One-time tokens (password reset, magic link)

Only the SHA-256 hash of each token is stored; the plaintext is delivered to the user by email once and never written to storage.

| Token type | Default TTL | Hard cap |
|---|---|---|
| Password reset | `30m` | 1 hour (A-14, cannot exceed) |
| Magic link | `15m` | 30 minutes (A-14, cannot exceed) |
| Email verification | `24h` | — |

The background cleanup deletes a link after it expired. Deleting the user deletes the links of the user at once.

The `allow_unsafe_ttl: true` per-realm flag removes the hard caps for development environments. Do not set this in production.

---

## 4. User data retention

### Retention policy

User records have **no automatic expiry**. A user account persists indefinitely until an operator explicitly deletes it via the Admin UI or API (`$ADMIN_TOKEN` is an access token of an administrator of that realm):

```bash
# Permanent deletion — irreversible
curl -X DELETE https://auth.example.com/admin/users/{user_id} \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "X-Realm-ID: $REALM_ID"
```

This cascades to every row keyed by the user: the credential record, credential
history, the password-reset watermark, MFA secrets, WebAuthn credentials and
their discoverable index, sessions and the session index, organization
memberships (both directions), OAuth consent records, federated identity links
(both directions), the SCIM `externalId` mapping (both directions), RBAC role
assignments and group memberships, and any agent the user owns. The links that
were mailed to the user and every invitation to the address, open or ended, go
too. Audit events that name the address stay until their retention ends.

The cascade is not one atomic transaction. Only its last step is: the primary
record, the email index and the 90-day email tombstone (§5) are written
together, so no crash can leave an email index pointing at a record that is
gone. Every earlier step is a separate durable write, so a crash part-way
through leaves some rows behind — the primary record survives that window, so
repeating the `DELETE` completes the cascade. A `DELETE` that answers `404`
after an interrupted delete has still swept the rows it found.

### GDPR right to erasure (Art. 17)

Hearth's user deletion API satisfies a GDPR erasure request for the core identity record. Operators are responsible for:

1. Triggering deletion in response to a verified erasure request.
2. Purging any copies of user data held in external systems (CRMs, analytics, data warehouses) that were populated from Hearth-issued JWTs or API responses.
3. Documenting the email tombstone reservation (see §5 below) in their privacy notice.

---

## 5. Email tombstone (A-20)

### What it is

When a user account is deleted, Hearth reserves the email address for **90 days** under the key `email:reserved:{normalized_email}`. During this window, the same email address cannot be used to register a new account. The old address of a user whose address changes is reserved in the same way, together with the ID of the user; the user can go back to it. Deleting the user removes the ID and starts the 90 days again. An invitation is the exception: a person whom an administrator invites again after the deletion can accept with the same address. The address that a living user left stays reserved for that user, also against an invitation.

### Why it exists

This prevents account-cycling attacks where a bad actor registers, abuses an account, deletes it, and immediately re-registers under the same email to obtain a fresh identity. The 90-day window is hardcoded and is not operator-configurable.

After the 90 days, the background cleanup deletes the record of a deleted user, and the next full compaction drops the deleted data from the files. The old address of a user who still exists stays recorded until another account takes it or the user is deleted. The value holds the time and, after a change of the address, the ID of the user; the normalized email is in the key.

### Privacy notice guidance

Operators subject to GDPR or CCPA must document this behavior in their privacy notice. Example disclosure language:

> "When you delete your account, your email address is temporarily reserved for 90 days to prevent account abuse. During this period your email address cannot be used to create a new account. After 90 days the reservation is removed and no further record of your email address is retained by [Product Name]."

---

## 6. Audit log on realm deletion

:::danger
Realm deletion permanently destroys the audit log for that realm. There is no recovery path.
:::

When `DELETE /admin/realms/{realm_id}` is called, Hearth performs a cascading delete that includes all audit log events for the realm. This is by design — the audit chain is realm-scoped and has no meaning independent of its realm.

**If you must retain audit records after deleting a realm** (e.g., for a compliance hold), export the audit log before issuing the deletion:

```bash
# Copy all events, one JSON object per line. The script is in the Audit Log Guide,
# "Compliance exports"; it ends with an error if it could not read every event.
# HEARTH_ADMIN_TOKEN is an access token of an administrator of that realm.
REALM_ID={realm_id} HEARTH_ADMIN_TOKEN="$REALM_ADMIN_TOKEN" \
  ./hearth-audit-copy.sh "audit-{realm}-$(date -u +%F).ndjson" || exit 1

# Then take the realm out of `realms:` in hearth.yaml and reload: that archives it.
# Delete it with a system-realm token (console page API Tokens).
SYSTEM_REALM_ID=00000000-0000-0000-0000-000000000000
curl -X DELETE https://auth.example.com/admin/realms/{realm_id} \
  -H "Authorization: Bearer $SYSTEM_TOKEN" \
  -H "X-Realm-ID: $SYSTEM_REALM_ID"
```

For frameworks with multi-year retention requirements (HIPAA, PCI DSS), maintain archived NDJSON exports in durable cold storage even after realm deletion.

---

## 7. Credential history

### What is retained

When a user changes their password, the previous password hash is appended to the credential history record (`cred:history:{user_uuid}`). Hearth does this only in a realm that sets `realms.<name>.auth.password_policy.history_depth`; by default no history is kept. Only hashes are stored; plaintext passwords are never retained.

### Retention duration

Credential history has **no automatic expiry**. It is retained for the lifetime of the user account and is deleted as part of cascading user deletion. It holds at most `history_depth` hashes.

### Purpose

The history is used exclusively to enforce password-reuse policies. It is not exposed via any API or audit log.

---

## 8. Compliance checklist

Use this checklist when preparing for an audit or completing a Data Protection Impact Assessment (DPIA).

### SOC 2 Type II

- [ ] Audit log integrity verification scheduled periodically (`POST /admin/audit/verify` with `X-Realm-ID`).
- [ ] Session TTL documented in access control policy.
- [ ] Admin API access restricted to named admin accounts; access logged.

### ISO 27001 (A.12.4 — Logging and monitoring)

- [ ] Audit logs exported and archived externally for at least 1 year (Hearth keeps 90 days by default).
- [ ] Alerting configured on `login_failed` events exceeding threshold.

### HIPAA (§164.312)

- [ ] Audit logs exported to external cold storage for 6-year compliance (Hearth keeps 90 days by default).
- [ ] Session idle timeout set to ≤30 minutes (`auth.session_idle_timeout_secs: 1800`).
- [ ] Automatic session logoff documented in your HIPAA policies.
- [ ] Email tombstone disclosure added to Business Associate Agreement (BAA) and privacy notice.
- [ ] User deletion procedure documented for responding to account-termination requests.

### GDPR / CCPA

- [ ] Privacy notice documents: email tombstone (90 days), session TTL.
- [ ] Data erasure procedure in place: `DELETE /admin/users/{user_id}` with `X-Realm-ID` for right-to-erasure requests.
- [ ] Audit log retention justified under Article 6 lawful basis (legitimate interest for security monitoring).
- [ ] Downstream systems that receive Hearth JWT claims have independent deletion procedures.
- [ ] Data Processing Agreement (DPA) references Hearth's sub-processor role if applicable.

---

## 9. Export and archival recommendations

For frameworks requiring retention beyond what is practical to keep in the Hearth engine, establish a scheduled export pipeline:

```bash
#!/usr/bin/env bash
# Example: nightly audit export for long-term archival
set -euo pipefail
REALM="production"
export REALM_ID HEARTH_ADMIN_TOKEN
DATE=$(date -u +%F)
ARCHIVE_DIR="/mnt/audit-archive/${REALM}"

mkdir -p "$ARCHIVE_DIR"

# The script is in the Audit Log Guide, "Compliance exports"
./hearth-audit-copy.sh "${ARCHIVE_DIR}/audit-${DATE}.ndjson" "$(date -u -d yesterday +%F)"

# Optionally ship to S3 / Azure Blob / GCS for long-term cold storage
# aws s3 cp "${ARCHIVE_DIR}/audit-${DATE}.ndjson" s3://your-audit-bucket/hearth/${REALM}/
```

