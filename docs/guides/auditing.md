# Audit Log Guide

**Audience:** operators and security engineers responsible for compliance, incident investigation, or audit-trail management.
**Goal:** Query, export, verify integrity of, and configure retention for the Hearth audit log on a realm.
**Time to complete:** 15–20 min.

Hearth records a tamper-evident audit log for every realm. Each event is appended to a per-realm HMAC-SHA256 hash chain so that truncation or modification is detectable. A signed chain head (last hash + event count) is persisted atomically with every append and prune, enabling detection of tail truncation in addition to internal reordering or deletion. This guide covers how to query, export, and retain audit events.

---

## What is logged

Every significant identity operation emits an audit event:

| Category | Examples |
|---|---|
| Authentication | login success, login failure, MFA enroll/verify, magic link sent |
| Users | user created, updated, deleted, password changed, password e-mail sent by an administrator |
| Sessions | session created, revoked |
| Tokens | access token issued, refresh token rotated, token revoked |
| Clients | OAuth client registered, updated, deleted |
| Roles / Groups | role created, updated, deleted, assigned, unassigned; group created, membership changed |
| Organizations | org created, updated, deleted, member added/removed, invitation sent |
| Realms | realm created, updated, deleted |
| Webhooks | webhook created, updated, deleted |
| Settings | reload of the configuration requested from the console (`config_updated`: `reload_requested`) |

Each event carries: `id`, `timestamp` (microseconds UTC), `action`, `actor` (user ID, "system", or "anonymous" for a caller who has not signed in; for a change made in the admin console or through the admin API, the admin's user ID, with the affected user in `metadata.subject`), `resource_type`, `resource_id`, and an optional `metadata` object.

A sign-in, a token refresh and an import store the change and its event in one write. Other admin changes store the event right after the change, so a server that is killed at that moment can leave a change without an event. In a cluster, an event that no leader could take is kept on the node and written later. It then holds the time of the change in `metadata.changed_at_micros` (microseconds UTC), and `timestamp` is the time at which it was written. An event that cannot be stored for another reason is reported in the server log.

### Failed sign-ins

A refused sign-in writes `login_failed` with the client's address in `metadata.ip`. `metadata.method` is `password`, `passkey`, `email_link` or `federation` (a return from an outside provider that was refused; `metadata.reason` says why, see [When an OIDC sign-in fails](./federation.md#when-an-oidc-sign-in-fails)); for the second step, `metadata.stage` is `mfa` and `metadata.factor` names the factor instead (`totp`, `recovery_code`, `email_code`, `passkey`). A right password, passkey or link for an account that gets no session is recorded too: `metadata.reason` is `account_disabled`, `account_unverified` or `access_ended` (the account was closed during the sign-in). For a link or a mailed code, `metadata.method` is then `email`. A name that matches no account is recorded as `unknown_account`, never as typed. A wrong password from a browser with a valid [device cookie](configuration-reference.md#securitydevice_cookies-a-53) has the `metadata.reason` `wrong_password_known_device`; it does not count for the lockout of the account. If `metadata.account` is `claimed`, the refused passkey or link named this account, but nobody proved to be its owner. A fault of the server itself, such as a storage error, is not recorded as a failed sign-in.

A refused SAML answer writes `saml_login_failed` instead, with the address and a `metadata.reason`:

| `reason` | Meaning |
|---|---|
| `browser` | The sign-in did not begin in this browser, and the answer is no portal entry that a connector allows |
| `portal_repeated` | The provider answered a sign-in request with another portal message |
| `relay_state` | The `RelayState` is unknown, used or expired |
| `parse` | The answer cannot be read |
| `user_id` | The answer lacks the attribute that `external_sub` is mapped to |
| `unknown_idp` | The connector is gone |
| `provider_refused` | The provider reports that the sign-in failed |
| `signature`, `expired`, `replay`, `audience`, `issuer`, `destination`, `algorithm` | The answer failed this check |
| `not_fresh` | The app asked for a new sign-in, and the provider did not confirm one |
| `invalid_authn_request` | The answer belongs to another sign-in request |
| `link` | The provider's account could not be linked to a user |
| `realm_suspended` | The realm is suspended |
| `session` | No session could be made, for example because the account is disabled |

An address that the realm's network list refuses writes `login_failed` with `metadata.reason` `network_policy`: on every page and API that checks the list, when a live session ends because of it, and when a refresh is refused. The event names the user only when a session or a finished sign-in proves it, and `metadata.session` names the session that ended. These events have a limit of their own, also 600 in 10 minutes per realm and server, so they never push out a real failed sign-in.

To keep an attack from filling the disk, a realm records at most 600 failed sign-ins of these kinds in 10 minutes, known and unknown accounts and `saml_login_failed` together. Begun sign-ins with a provider (`federation_login_started`, `saml_login_initiated`) have their own limit of the same size. Further ones are counted, and the next recorded event holds their number in `metadata.not_recorded`. `login_locked` and wrong second-factor codes are always recorded. The limit counts per server, so a cluster of three can record up to three times as many.

`session_created` holds the method in `metadata.method` and, when one was used, the second factor in `metadata.second_factor`.

---

## Viewing events

### Admin UI

`/ui/admin/realms/{realm}/audit` — the audit log page. Filter by actor, action, agent, tool, or date range. Each row expands to show full metadata. The page shows the newest events first.

### Console API

This route takes a console session, see [Retention](#retention). For a bearer token, use
[`GET /admin/audit`](#admin-api-bearer-token).

`GET /ui/admin/api/realms/{realm}/audit/events`

Returns a JSON object:

```json
{
  "realm_id": "<uuid>",
  "count": 3,
  "events": [
    {
      "id": "<uuid>",
      "timestamp": 1716163200000000,
      "action": "UserCreated",
      "actor": "<user-uuid>",
      "resource_type": "user",
      "resource_id": "<user-uuid>",
      "metadata": { "email": "alice@example.com" }
    }
  ]
}
```

**Query parameters:**

| Parameter | Description |
|---|---|
| `actor` | Filter by actor: user UUID, e-mail address, "system" or "anonymous" |
| `action` | Filter by action name, in either spelling (`UserCreated` or `user_created`) |
| `start_date` | Start of date range, `YYYY-MM-DD` (inclusive) |
| `end_date` | End of date range, `YYYY-MM-DD` (inclusive) |
| `limit` | Max events to return (default 200, max 1 000) |
| `agent_id` | Events that name this agent, see below |
| `tool` | Events about the tool with exactly this name |

A filter that Hearth cannot read, such as an action that does not exist or a date in another form,
is refused with `400`.

**Agent and tool.** `agent_id` takes the ID that the agent pages show, with or without `agt_`. It finds
every event that names the agent: changes to the agent itself, approval requests, tool calls, and token
exchanges in which the agent acted or stands anywhere in the delegation chain (`metadata.delegation_chain`).
Agents and tools have no index, so on a large log add a date range to keep the search short.

**Action names.** An action has two spellings. JSON answers, the NDJSON export and the body of a
webhook say `UserCreated`. The CSV export, the header `X-Hearth-Event` and `event_filters` of the
examples say `user_created`. Every place that reads an action name takes both.

**Order.** With no `start_date`, the response holds the newest events, newest first. Hearth
reads back from the end of the range in growing time windows (1 hour, 1 day, 7 days, 30 days,
365 days, then the rest of the log) and stops when it has `limit` events, so a busy realm reads
only its recent events. With a `start_date`, the events come oldest first from that date, so a
script can read the log page by page: start the next request at the timestamp of the last event.

**Example:**

```bash
curl https://auth.example.com/ui/admin/api/realms/production/audit/events \
  -b "hearth_ui_session=$SESSION; hearth_ui_csrf=$CSRF" \
  -G \
  --data-urlencode "action=user_created" \
  --data-urlencode "start_date=2026-05-01" \
  --data-urlencode "limit=100"
```

---

## Exporting events

`GET /ui/admin/realms/{realm}/audit/export`

Downloads every event that matches the filters as a file attachment, oldest first. The buttons
**Export JSON** and **Export CSV** on the audit page use it with the filters of the page. The response format is determined by the `format` parameter:

| `format` | Content-Type | Filename |
|---|---|---|
| *(omitted or any non-csv value)* | `application/x-ndjson` | `audit-{realm}-{date}.ndjson` |
| `csv` | `text/csv; charset=utf-8` | `audit-{realm}-{date}.csv` |

NDJSON (newline-delimited JSON) is the default and is suitable for streaming into log aggregators, SIEM tools, and `jq` pipelines. CSV is useful for spreadsheet analysis. In the CSV file, a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'`, so that a spreadsheet does not run it as a formula. The CSV export of the user list does the same. NDJSON holds the values unchanged.

**Example — download NDJSON and pipe to jq:**

```bash
curl -sf "https://auth.example.com/ui/admin/realms/production/audit/export" \
  -b "hearth_ui_session=$SESSION" \
  | jq -r 'select(.action == "LoginFailed") | [.timestamp, .actor, .metadata.ip] | @tsv'
```

**Example — download CSV:**

```bash
curl -sf "https://auth.example.com/ui/admin/realms/production/audit/export?format=csv" \
  -b "hearth_ui_session=$SESSION" \
  -o audit-production-$(date +%F).csv
```

Accepts the same `actor`, `action`, `start_date`, `end_date`, `agent_id` and `tool` query parameters as the events API above.
`limit` is optional here and has no maximum: `limit=500` gives the 500 oldest matching events.

An export needs the permission `hearth.export` next to `hearth.admin`; the role `realm.admin` holds both.
Without it the answer is `403`. The exports of the
console and of the admin API count together to the limit of `security.backup.export_rate_limit`
(10 per user and hour by default); above it the answer is `429`. Each export writes a
`realm_export_watermarked` event with the user, the kind of export and the realm. The same holds for the
CSV export of the user list.

If Hearth cannot read an event, it breaks the download off, and `curl` ends with an error. Do not
use the file then. Without an error, the file is whole.

This route takes the console session, see [Retention](#retention). For a script with a bearer
token, see [Compliance exports](#compliance-exports).

---

## Retention

The retention, prune and events routes under `/ui/admin/api/` belong to the admin console. They take the
session of a signed-in operator, not a bearer token, and a `POST` also needs the console's
CSRF value in `X-CSRF-Token`. Copy both from the browser's cookies after you sign in:

```bash
SESSION="<value of the hearth_ui_session cookie>"
CSRF="<value of the hearth_ui_csrf cookie>"
```

`{realm}` is the realm's name. The period is set in `hearth.yaml`; the console and its API only read it.

### Read the current retention policy

`GET /ui/admin/api/realms/{realm}/audit/config`

```bash
curl https://auth.example.com/ui/admin/api/realms/production/audit/config \
  -b "hearth_ui_session=$SESSION; hearth_ui_csrf=$CSRF"
```

Response:

```json
{ "retention_days": 90 }
```

A value of `0` means unlimited retention — events are never automatically pruned.

### Change the retention policy

Set it in `hearth.yaml`, then restart or reload Hearth:

```yaml
realms:
  my-realm:
    audit:
      retention_days: 365   # 0 = never prune automatically
```

**Special values:**

| Value | Effect |
|---|---|
| `90` | Default — keep events for 90 days |
| `0` | Unlimited — never automatically prune |
| `N` | Keep events for N days, at most `36500`; prune older on next scheduled run |

### Scheduled vs. manual pruning

Automatic background pruning runs according to Hearth's internal maintenance schedule. To immediately delete all events older than the configured window, call the manual prune endpoint.

Events are removed in the order they were recorded, so that the chain of the events left can still be checked. After a clock change this has two limits: an event dated too early stays until the events recorded before it are old enough, and an event dated in the future goes together with the next old enough event recorded after it.

---

## Manual prune

`POST /ui/admin/api/realms/{realm}/audit/prune`

Immediately deletes all audit events older than `retention_days`. Returns the count of deleted records.

```bash
curl -X POST https://auth.example.com/ui/admin/api/realms/production/audit/prune \
  -b "hearth_ui_session=$SESSION; hearth_ui_csrf=$CSRF" \
  -H "X-CSRF-Token: $CSRF"
```

Response:

```json
{ "deleted": 1432 }
```

If `retention_days` is `0` (unlimited), the endpoint returns `{"deleted": 0}` without touching any events.

The prune is recorded as `audit_log_pruned`, with the number of deleted events in `metadata.deleted`. `metadata.complete` is `false` for a prune that failed half way; it has no `deleted` then.

**When to use manual prune:**

- GDPR / CPRA right-to-erasure requests (set a short window, then prune immediately).
- COPPA compliance — reduce stored personal data before an audit.
- Recovering disk space before a scheduled backup.
- Testing retention behavior in staging without waiting for the background job.

:::note[Hash chain integrity after pruning]
Pruning re-anchors the HMAC-SHA256 chain to the last-pruned event's hash, so the retained window continues to verify correctly — `verify_integrity` does **not** flag the pruned prefix as a tampering violation, and the surviving events form a coherent chain from the new anchor point. An unbroken chain from the original genesis is no longer available after a prune. If your compliance policy requires a continuous chain from genesis, export the events first, then prune.
:::

---

## Integrity verification

In the admin console, open the audit page of the realm and choose the check of the chain. For a script, use `POST /admin/audit/verify` with an admin bearer token (see below).

The check recomputes the HMAC-SHA256 hash chain of the realm's audit log. Use it to detect storage corruption, unauthorized deletion, or tail truncation (removing the newest events). The signed chain head is compared against the events on every check: a missing or mismatched head is reported as a violation even if all surviving events form an internally valid chain.

```bash
curl -X POST https://auth.example.com/admin/audit/verify \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "X-Realm-ID: $REALM_ID"
```

The answer is `200` in both cases: `{"ok": true, "event_count": <n>}` for an intact log, and `"ok": false` for a broken one. So a script must read `ok`, not only the status. The console shows the same result as a message. For a broken log, the server log names the first place that is wrong, in the error `the audit log of the realm failed its integrity check`: the number, ID and time of the changed event, the number of the missing event, or the number at which the log ends too early. The metric `hearth_audit_integrity_failures_total` counts the failed checks.

A data directory that was put back from an older copy passes the check, because the log in that copy is intact: the check sees what the store holds, not what it held later. If you must notice this, send the events to a second system as well (a webhook subscription or a regular export) and compare the newest event there with the newest one in Hearth.

The check follows the order in which the events were recorded, not their times, so a changed server clock does not make it fail. It does not hold up new events. One check per realm runs at a time.

If a realm answers "not ok" right after an upgrade, see [Audit chain check after the move to one audit engine](./upgrading.md#audit-chain-check-after-the-move-to-one-audit-engine): older versions could split the chain without changing an event.

### Admin API (bearer token)

Both operations are also available on the REST admin API, for scripts that authenticate
with an admin bearer token and `X-Realm-ID` rather than a console session:

| Operation | Route |
|---|---|
| List audit events | `GET /admin/audit` — with no `start_time`, the newest events first; with a `start_time` (Unix microseconds), the oldest first from it. Takes `actor`, `action`, `start_time`, `end_time`, `agent_id`, `tool` and `limit` (default 50, max 200) |
| Verify the hash chain | `POST /admin/audit/verify` — answers `200` with `{"ok": <bool>, "event_count": <n>}` |

```bash
curl -X POST https://auth.example.com/admin/audit/verify \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "X-Realm-ID: $REALM_ID"
```

Both routes require a token carrying the `hearth.realm.admin` permission (or `hearth.admin`); a
token with only `hearth.users.admin` or other sub-admin permissions receives `403`. These replace
the `AuditService` gRPC methods removed in 3.0.0.

---

## Recommended practices

### Compliance exports

For SOC 2 / ISO 27001 / PCI-DSS audit trails, copy the events to immutable object storage (e.g., S3 Object Lock) every night. The script reads [`GET /admin/audit`](#admin-api-bearer-token) page by page and writes one JSON object per line. It needs `jq`.

```bash
#!/bin/bash
# hearth-audit-copy.sh FILE [FIRST_DAY]
# Writes the events of one realm from FIRST_DAY (YYYY-MM-DD, UTC) on, or all events, to FILE.
set -euo pipefail
file=$1
from=$(( $(date -u -d "${2:-1970-01-01}" +%s) * 1000000 ))
work=$(mktemp)
trap 'rm -f "$work"' EXIT
while :; do
  page=$(curl -sf --retry 10 -G "https://auth.example.com/admin/audit" \
    -H "Authorization: Bearer $HEARTH_ADMIN_TOKEN" \
    -H "X-Realm-ID: $REALM_ID" \
    -d "start_time=$from" -d "limit=200")
  jq -c '.events[]' <<<"$page" >> "$work"
  [ "$(jq '.events | length' <<<"$page")" -eq 200 ] || break
  next=$(jq '.events[-1].timestamp' <<<"$page")
  [ "$next" != "$from" ] || { echo "over 200 events in one microsecond" >&2; exit 1; }
  from=$next
done
awk '!seen[$0]++' "$work" > "$file"
```

```bash
# Every night: the events since the start of yesterday
./hearth-audit-copy.sh "/tmp/audit-$(date -u +%F).ndjson" "$(date -u -d yesterday +%F)" \
  && aws s3 cp "/tmp/audit-$(date -u +%F).ndjson" "s3://my-audit-bucket/hearth/production/"
```

Two nightly files overlap; the event `id` tells which events are the same.

### Retention recommendations

| Use case | `retention_days` |
|---|---|
| General production (recommended minimum) | `90` |
| PCI-DSS / SOC 2 (requires 1 year) | `365` |
| GDPR-sensitive (minimize stored PII) | `30`–`90` + external archive |
| Developer / staging environment | `7`–`30` |
| Unlimited (self-managed deletion) | `0` |

### Per-realm retention

Each realm has its own retention policy. A multi-tenant deployment might set a short window for dev realms and a longer one for production:

```yaml
realms:
  dev:
    audit:
      retention_days: 14
  production:
    audit:
      retention_days: 365
```
