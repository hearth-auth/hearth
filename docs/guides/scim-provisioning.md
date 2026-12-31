# SCIM Provisioning Guide

**Audience:** operators integrating an external identity provider (Okta and other SCIM 2.0 clients) for automated user provisioning and deprovisioning.

Hearth implements SCIM 2.0 (RFC 7643 + RFC 7644) for each realm at `/realms/<realm-name>/scim/v2`. When you configure your IdP to point at this endpoint, it can push user and group changes to Hearth automatically — creating accounts, updating profiles, suspending leavers, and syncing group memberships.

## Prerequisites

- A running Hearth instance (see [Quick Start](../../README.md#quick-start)).
- An admin token or access to `hearth.yaml` to configure the SCIM bearer token.
- The name of the realm you want to provision into.

## Enabling SCIM for a realm

SCIM is enabled per realm by setting a static bearer token in `hearth.yaml`. Hearth stores only the SHA-256 hash of this token — the plaintext is never persisted after startup.

```yaml
realms:
  my-realm:
    scim:
      bearer_token: "${SCIM_PROVISIONING_TOKEN}"
```

`${SCIM_PROVISIONING_TOKEN}` is resolved from the environment at startup. Use a securely-generated random value:

```bash
openssl rand -hex 32
```

After editing `hearth.yaml`, run `hearth config reload` or restart Hearth. To change the token, set the new value and reload: the old token stops working at once. Once a realm has a bearer token, SCIM accepts only that token for the realm; admin JWTs are rejected with `401`.

### Admin-JWT fallback (no bearer token configured)

A realm with no SCIM bearer token accepts an admin access token for the same realm instead. The token must carry the permission the resource's admin twin requires, or `hearth.admin`:

| Resource | Required permission | Same rule as |
|----------|---------------------|--------------|
| `/Users` (every method, reads included) | `hearth.users.admin` | REST `/admin/users*` |
| `/Groups` (every method, reads included) | `hearth.realm.admin` | REST `/admin/organizations*` |

Any other admin permission (`hearth.clients.admin`, `hearth.agents.admin`, or the wrong one of the two above) is refused with `403 Forbidden`.

The discovery endpoints (`/ServiceProviderConfig`, `/Schemas`, `/ResourceTypes`) accept the realm's SCIM bearer token as well as any admin token for the realm, on both kinds of realm.

## Base URL

Use the realm's own base URL. The path names the realm, so the IdP needs only this URL and the bearer token:

```
http://<host>:<port>/realms/<realm-name>/scim/v2
```

In production with TLS: `https://<host>/realms/<realm-name>/scim/v2`

Use the realm **name** (for example `acme`), not its UUID. An unknown realm name answers `404`.

The URLs that Hearth writes in responses (`meta.location` and the `Location` header of a create) start with the base URL that the request used.

A request to the realm base URL does not need `X-Realm-ID`. If it sends the header, the header must name the same realm as the path. Otherwise Hearth answers `400` with the error `realm_mismatch`.

### Header-based base URL

Hearth also serves SCIM at `/scim/v2`. There, the `X-Realm-ID` header selects the realm, and every request must send it:

| Header | Value |
|--------|-------|
| `Authorization` | `Bearer <your-token>` |
| `X-Realm-ID` | The realm UUID (not the realm name) |

Use this base only for a client that can send a custom header. The two bases accept the same credentials and serve the same endpoints.

## Authentication

Every SCIM request sends the token in the `Authorization` header:

```bash
SCIM_TOKEN="your-provisioning-token"
SCIM_BASE="http://127.0.0.1:8420/realms/my-realm/scim/v2"

curl -X GET "$SCIM_BASE/Users" \
  -H "Authorization: Bearer $SCIM_TOKEN"
```

A token of one realm does not work on another realm's base URL (`401`).

Rate limit: 100 requests per minute per realm, for the provisioning token and for admin tokens. `security.rate_limiting.admin_per_minute` in `hearth.yaml` changes it (`0` switches it off); the same key also limits each user of the admin API. For the first import of a large directory, raise it: 10,000 users take about 100 minutes at the default. An answer `429` has a `Retry-After` header with the seconds to wait.

## What Hearth does with a request it cannot carry out

Hearth carries out a request in full or answers a SCIM error (RFC 7644 §3.12) and changes nothing. The error names the reason in `scimType` and `detail`. This includes a body that is not valid JSON, an empty or misspelled `Operations` list (`400 invalidSyntax`), and a PATCH path that Hearth does not support (`400 invalidPath`). An address below the base URL that does not exist answers a SCIM error with `404`, and a method that a resource does not take answers `405`.

There is one exception: a group request that adds and removes more than 1,000 members together is stored in steps of 1,000. If a later step fails, the error says that a part is stored. Send the same request again to finish it. A request with `If-Match` first needs the current `ETag`, because the stored part changed it: read the group, then send the request with the new value (see [Group provisioning](#group-provisioning)). After a `500`, read the group before you send the request again.

`POST` and `PUT` ignore attributes that Hearth does not store, for example `title`, `phoneNumbers` or `password`, and `meta`, which only Hearth writes. A PATCH ignores the profile attributes that Hearth does not store: `title`, `nickName`, `profileUrl`, `userType`, `preferredLanguage`, `locale`, `timezone`, `phoneNumbers`, `ims`, `photos`, `addresses`, `x509Certificates`, `name.formatted`, `name.middleName`, `name.honorificPrefix`, `name.honorificSuffix`, and the attributes of the enterprise user extension (`employeeNumber`, `costCenter`, `organization`, `division`, `department`, `manager`). So a request that changes a job title and disables the user disables the user. A PATCH of `password`, `groups`, `roles` or `entitlements`, of a second address, or of a name that SCIM does not define still answers `400 invalidPath`, because ignoring it would hide that Hearth did not do it.

A realm can require attributes for its users. SCIM cannot set them, so a create in such a realm answers `400 invalidValue` with the name of the missing attribute.

Attribute names are read in any letter case, with or without the schema URN in front, for example `urn:ietf:params:scim:schemas:core:2.0:User:active`. A request that names one attribute twice in different spellings answers `400 invalidSyntax`.

## Endpoints

All paths are relative to the base URL.

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/ServiceProviderConfig` | Capability advertisement (RFC 7643 §5) |
| `GET` | `/ResourceTypes`, `/ResourceTypes/{id}` | Supported resource types, as a list or one by one |
| `GET` | `/Schemas`, `/Schemas/{id}` | Schema definitions, as a list or one by one |
| `GET` `POST` | `/Users` | List / create users |
| `GET` `PUT` `PATCH` `DELETE` | `/Users/{id}` | Read / replace / update / delete a user |
| `GET` `POST` | `/Groups` | List / create groups |
| `GET` `PUT` `PATCH` `DELETE` | `/Groups/{id}` | Read / replace / update / delete a group |

## User provisioning

### Create a user

```bash
curl -X POST "$SCIM_BASE/Users" \
  -H "Authorization: Bearer $SCIM_TOKEN" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
    "userName": "alice@example.com",
    "externalId": "okta-user-abc123",
    "name": {
      "givenName": "Alice",
      "familyName": "Smith"
    },
    "displayName": "Alice Smith",
    "emails": [{"value": "alice@example.com", "primary": true}],
    "active": true
  }'
```

A user has one address. `userName` and the primary email must be the same address; otherwise Hearth answers `400 invalidValue`. Hearth does not store other email addresses that stand next to the primary one.

Without `displayName`, Hearth uses the first and last name, and then the address. Without `active`, a new user is active.

With the provisioning token, you can create a user again under the address of a user that was deleted. The new user has a new `id` and nothing of the old account. An admin token gets an error while the address is reserved.

### Replace a user (PUT)

`PUT` sets the address, the names and `externalId`, and clears the first name, the last name and the `externalId` that the request does not send. `displayName` and `active` are different: without them, the user keeps the current display name and status, so a disabled user stays disabled.

### Update a user (PATCH)

A PATCH changes only the attributes it names. Hearth supports these paths:

| Path | Maps to |
|------|---------|
| `active` | Account enabled / disabled |
| `name.givenName` | First name |
| `name.familyName` | Last name |
| `displayName` | Display name |
| `name` | First and last name; a part that the value does not name stays |
| `userName` | Address of the user |
| `emails`, `emails[type eq "work"].value`, `emails[primary eq true].value` | Address of the user, the same one as `userName` |
| `externalId` | External ID |

The address can be changed but not removed. A request with two different primary addresses, and a PATCH that adds a second address or lists several addresses without a primary one, answer `400 invalidValue`. An operation without `path` names the attributes in its `value` object.

```bash
curl -X PATCH "$SCIM_BASE/Users/<id>" \
  -H "Authorization: Bearer $SCIM_TOKEN" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    "Operations": [
      {"op": "replace", "path": "active", "value": false}
    ]
  }'
```

Setting `active: false` disables the Hearth account and ends the user's sessions and refresh tokens. The user cannot log in until re-enabled. Hearth also reads `active` sent as the text `"True"` or `"False"`, in any letter case. The same applies to `primary` of an email address.

If the user registered themselves and never verified the address, the first change of `active`
also removes the password, second factors, passkeys and provider links set until then, and ends open
sessions and mailed links: the directory vouches for the person, not for whoever chose that
password. The person signs in through an external provider, or sets a password with "forgot
password". Without an email transport, an administrator sets a password on the user's edit page.
Users that SCIM created, and users with a verified address, keep their sign-in methods.

A single PATCH request may contain at most **1,000 operations**. Requests with more than 1,000 entries in the `Operations` array are rejected with `413 Content Too Large` before any operation is applied.

### Deprovision a user

```bash
curl -X DELETE "$SCIM_BASE/Users/<id>" \
  -H "Authorization: Bearer $SCIM_TOKEN"
```

This permanently removes the user and all associated sessions, credentials, and indexes within the realm.

### Admin principal protection

SCIM provisioning tokens (bearer-token auth) cannot modify or delete admin principals. Any PATCH, PUT, or DELETE request targeting a user whose effective permissions include any admin permission — `hearth.admin`, `hearth.users.admin`, `hearth.realm.admin`, `hearth.clients.admin` or `hearth.agents.admin` — is rejected with `403 Forbidden`, regardless of which operations the request contains. The protected set is the same list that admits a token to the admin API.

Requests authenticated with an admin JWT (the fallback path above) are subject to the same privilege ceiling as the REST admin API: the caller may not modify or delete a user who holds an admin permission the caller lacks. `hearth.admin` outranks everyone; a `hearth.users.admin` sub-admin may act only on users whose admin permissions it holds itself.

The same rule covers Groups: `POST /Groups`, and `PUT` or `PATCH /Groups/{id}`, that add or remove a member holding an admin permission the caller lacks (organization-scoped admin permissions included), and `DELETE /Groups/{id}` of an organization with such a member, answer `403` before anything is written. The provisioning token holds no admin permission, so it may not add an admin principal to a group, remove one, or delete a group that has one as a member.

An owner or administrator of the organization cannot be removed through SCIM, with either kind of token. Such a `PUT` or `PATCH` answers `403` and changes nothing. Change the member's role in Hearth first.

If you need to deprovision or demote an admin user via SCIM:
1. Remove the admin role from the user through the Admin API or Admin UI first.
2. Retry the SCIM operation after the role change has taken effect.

## Group provisioning

SCIM Groups are Hearth organizations. An organization created through SCIM (`POST /Groups`) carries a durable "provisioned by SCIM" marker; no request field sets or clears it, and backups carry it. The realm's SCIM **bearer token** may read every organization but may replace, patch or delete **only** the ones SCIM created — an organization created through the admin API, the console or `hearth.yaml` answers `403` to the token's `PUT`, `PATCH` and `DELETE`. Admin-token callers on the fallback path keep their rights (they need `hearth.realm.admin`, see above).

A group's `members` is always its full membership: `GET` lists every member, and `PUT` / `PATCH` reconcile against every member, however large the organization. A membership change is checked before anything is written — a member id that is not a user of the realm answers `400 invalidValue`, and adding or removing an out-ranking member, adding a member to a suspended organization, and a member list over the organization's `max_members` answer `403`. The limit counts the members after the change, so a full group can exchange a member. The name, the `externalId` and up to 1,000 member changes are stored in one step, together with the removal of the organization roles of each member who leaves. When two `PUT` requests arrive at once, one member list wins as a whole; the lists are not mixed.

### Change the members (PATCH)

| Operation | Result |
|-----------|--------|
| `add` with path `members`, or without a path and `members` in the value | Adds these members and keeps the others |
| `remove` with path `members[value eq "<id>"]` | Removes this member |
| `remove` with path `members` and a list of members | Removes these members |
| `remove` with path `members` and no value | Removes every member |
| `replace` with path `members` | Sets the full list |

`displayName` and `externalId` can be changed too. A member change gives the group a new `ETag`.

A removed member no longer gets the roles of the organization when a token is issued or refreshed.

### Create a group

```bash
curl -X POST "$SCIM_BASE/Groups" \
  -H "Authorization: Bearer $SCIM_TOKEN" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
    "displayName": "Engineering",
    "externalId": "okta-group-eng",
    "members": [
      {"value": "<hearth-user-id>", "$ref": "/realms/my-realm/scim/v2/Users/<hearth-user-id>", "display": "Alice Smith"}
    ]
  }'
```

Any name works, in any script. Hearth makes the slug of the organization from the name, and adds a few random characters if that slug is taken or reserved. Group memberships created via SCIM are visible in the Admin UI and used in RBAC role resolution.

## Attribute mapping reference

| SCIM attribute | Hearth field | Notes |
|---------------|--------------|-------|
| `id` | `UserId` | Server-assigned; omit on POST |
| `externalId` | External ID index | Stored for IdP correlation |
| `userName` | Primary email | Must be the same address as the primary email |
| `name.givenName` | First name | |
| `name.familyName` | Last name | |
| `displayName` | Display name | Falls back to the first and last name, then to `userName` |
| `emails[primary=true].value` | Primary email | Only the primary address is persisted; answers name its `type` as `work` |
| `active` | Account status | `true` → Active; `false` → Disabled; absent → no change (`PUT`, `PATCH`) or Active (`POST`) |
| `meta.created` | Created timestamp | ISO 8601, read-only |
| `meta.lastModified` | Updated timestamp | ISO 8601, read-only |
| `meta.version` | ETag (`W/"<micros>"`) | Weak ETag for optimistic concurrency |

`POST` and `PUT` ignore other attributes. A PATCH ignores the profile attributes that [Hearth does not store](#what-hearth-does-with-a-request-it-cannot-carry-out) and answers `400 invalidPath` for the rest.

## Filtering

The `filter` query parameter supports these operators on User and Group resources:

`eq`, `ne`, `co` (contains), `sw` (starts-with), `ew` (ends-with), `pr` (present), combined with `and` / `or`.

```
GET /realms/my-realm/scim/v2/Users?filter=userName eq "alice@example.com"
GET /realms/my-realm/scim/v2/Users?filter=active eq true
```

A filter can name these attributes, with or without the schema URN in front:

| Resource | Attributes |
|----------|------------|
| `/Users` | `id`, `externalId`, `userName`, `displayName`, `name.formatted`, `name.givenName`, `name.familyName`, `emails`, `emails.value`, `emails.primary`, `emails.type`, `active`, `meta.resourceType` |
| `/Groups` | `id`, `externalId`, `displayName`, `members`, `members.value`, `meta.resourceType` |

Any other attribute answers `400 invalidFilter`. `members` takes `eq` and `ne` with a user id, so
`id eq "<group>" and members eq "<user>"` tells whether a user is in a group. The answer lists the
whole group.

Text in a filter is a JSON string: write `\"` for a quotation mark and `\\` for a backslash.

On `/Users`, an `eq` on `userName`, `emails.value`, `externalId` or `id` reads an index, alone
or as one side of an `and`. It costs the same in a realm of any size. `externalId` is
case-exact (RFC 7643); the other three ignore case.

Any other `/Users` filter, for example `active eq true` or `displayName co "Smith"`, reads every
user of the realm. On `/Groups`, an `eq` on `id`, `externalId` or `members` reads an index; any
other filter reads every group. In a realm with more than 10,000 users (or groups), such a
filter gets `400` with `"scimType": "tooMany"` (RFC 7644 §3.12), not the matches of part of the
realm. Use an indexed `eq` there, or page through the list without a filter.

## Pagination

Use `startIndex` (1-based) and `count` for page navigation:

```
GET /realms/my-realm/scim/v2/Users?startIndex=1&count=25
```

Response wraps results in a `ListResponse`:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
  "totalResults": 150,
  "startIndex": 1,
  "itemsPerPage": 25,
  "Resources": [...]
}
```

Without a filter, `/Users` reads one page per request, and `totalResults` is the exact number
of users in the realm. Pages are in user-id order. `count` is at most 200.

Page in sequence (`startIndex=1`, then `1 + count`, and so on). Hearth remembers where each page
ended, so the next page in sequence starts there: it reads only its own users, and a user deleted
from an earlier page does not make the client skip a user. In a cluster this holds when one node
answers all pages: a user can be skipped when another user is deleted while different nodes answer. Another `startIndex` (a jump) also
works, but it reads the user keys up to that position.

`/Groups` pages in the same way, and lists every group of the realm. A `startIndex` below 1 is read as 1, and a
`count` below 0 as 0.

## Configuring Okta

1. In your Okta Admin console go to **Applications → Your App → Provisioning → Integration**.
2. Set **SCIM connector base URL** to `https://<your-hearth-host>/realms/<realm-name>/scim/v2`.
3. Set **Unique identifier field for users** to `userName`.
4. Set **Authentication Mode** to **HTTP Header** with your bearer token.
5. Enable: **Import Users**, **Create Users**, **Update User Attributes**, **Deactivate Users**.

## Optimistic concurrency (ETag / `If-Match`)

Every single-resource response from Hearth's SCIM API carries a weak ETag header:

```
ETag: W/"1720000000000000"
```

The value is the resource's last-modified timestamp in microseconds. Store it on the initial read and echo it on subsequent writes to prevent lost updates when two operations race.

```bash
# 1. Read a user and capture the ETag
RESP=$(curl -s -D - "$SCIM_BASE/Users/$USER_ID" \
  -H "Authorization: Bearer $SCIM_TOKEN")
ETAG=$(echo "$RESP" | grep -i '^etag:' | awk '{print $2}' | tr -d '\r')

# 2. Update the user, supplying the captured ETag
curl -X PATCH "$SCIM_BASE/Users/$USER_ID" \
  -H "Authorization: Bearer $SCIM_TOKEN" \
  -H "If-Match: $ETAG" \
  -H "Content-Type: application/scim+json" \
  -d '{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Alice Johnson"}]}'
```

If the resource was modified by another request between your read and your write, Hearth returns `412 Precondition Failed` instead of silently overwriting. Re-fetch the resource to obtain the current ETag, then retry.

`If-Match` is optional. Requests without it are accepted unconditionally.

## Audit log

Each SCIM write leaves an event whose actor is the administrator, or `scim_token:<realm id>` for the provisioning token. `scim_user_updated` and `scim_group_updated` name the attributes that changed in `changed`, without their values. `external_id` is the exception: it is the directory's key for the entry, and the event has it; `scim_user_updated` also has the status after the change in `active`. `group_member_added` and `group_member_removed` name the user as the resource and the group in `org_id`.

```json
{"via": "scim", "external_id": "okta-user-abc123", "changed": ["active"], "active": false}
```

## Known limitations

The following SCIM features are deferred to a future hardening release:

- PATCH filter paths other than the ones listed above.
- `/Bulk`, `/Me`, sorting (`sortBy`, `sortOrder`), and attribute projection (`attributes`, `excludedAttributes`).
- Enterprise User Schema extension (`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User`): Hearth accepts and ignores its attributes.

## Troubleshooting

| Symptom | Likely cause |
|---------|-------------|
| `403 Forbidden` on auth | Wrong realm UUID in `X-Realm-ID` (header base URL), realm not active, or — on the admin-JWT fallback — the token lacks `hearth.users.admin` (`/Users`) / `hearth.realm.admin` (`/Groups`) and `hearth.admin`. |
| `403 Forbidden` on PATCH / PUT / DELETE, or on `POST /Groups` | The target user, or a member the request adds or removes, holds an admin permission (`hearth.admin` or any `hearth.*.admin`) the caller lacks. SCIM bearer tokens cannot mutate admin principals at all. Remove the admin role first, or use an admin JWT that outranks the target. |
| `403 Forbidden` on `PUT` / `PATCH` / `DELETE /Groups/{id}` with the bearer token | The organization was not created through SCIM; the provisioning token may modify only organizations it created. |
| `401 Unauthorized` | Bearer token mismatch, or the token belongs to another realm than the base URL names. |
| `400 Bad Request` / `invalidValue` | Header base URL (`/scim/v2`) only: missing `X-Realm-ID` header, or non-UUID value. Use the realm base URL instead. |
| `400 Bad Request` / `realm_mismatch` | Realm base URL: the request sent an `X-Realm-ID` that names another realm. Remove the header. |
| `404 Not Found` on every request | Realm base URL: no realm has that name. Use the realm name, not its UUID. |
| `412 Precondition Failed` | Stale `If-Match` validator — the resource was modified after your last read. Re-fetch the resource, capture the new `ETag`, and retry. |
| `403 Forbidden` on a group `PUT` / `PATCH` that names an owner or administrator | SCIM cannot remove an owner or administrator of the organization. Change the member's role in Hearth, then retry. |
| `400 Bad Request` / `invalidValue` that names `userName` | The IdP sends a `userName` that is not the primary email. Map both to the same attribute. |
| `429 Too Many Requests` | Rate limit exceeded (100 requests per minute and realm by default). Wait for the seconds in `Retry-After`, or raise `security.rate_limiting.admin_per_minute`. |
| `429 Too Many Requests` with `HEARTH_QUOTA_EXCEEDED` in `detail`, without `Retry-After` | The realm is full: `realms.<name>.quotas.max_users` or `max_orgs` is reached. Raise the limit or delete users or groups. Waiting does not help. |
| User created but cannot log in | `active` was `false` on provisioning. Send a PATCH to set `active: true`. |
