# Admin REST API Reference

The Admin REST API is a bearer-token-authenticated HTTP API served at the root `/admin` prefix. It is distinct from the admin UI at `/ui/admin/` — the REST API is intended for automation, provisioning scripts, and SIEM integrations.

**Authentication:** All admin endpoints require an `Authorization: Bearer <token>` header. The token must belong to a user of the target realm with the `hearth.admin` permission; a narrower admin permission such as `hearth.users.admin` is enough where the text says so. Pass the realm in the `X-Realm-ID` header, as a UUID: a realm name gets `400`. To get a token, see [Get an admin token for a realm](api-reference.md#get-an-admin-token-for-a-realm).

**When a role change takes effect:** Each call counts only the permissions that the token carries and that the user still holds in the whole realm. An administrator who loses an admin permission gets `403` from the next call on, also with a token issued before; the user stays signed in to other apps. In a cluster this holds on each node as soon as it has applied the change. A permission the user gets later counts from the next token on. When Hearth cannot read the user's permissions, it answers `503`. The same rules apply to SCIM and to `POST /register` with an admin token.

---

## Users

**Privilege ceiling.** The user endpoints need `hearth.users.admin` (or `hearth.admin`). In
addition, an admin may not modify, re-email, disable, reset or delete a user who holds an admin
permission the admin lacks: `hearth.admin` outranks every sub-admin, and a sub-admin may act on
another user only when it holds every admin permission (`hearth.admin`, `hearth.users.admin`,
`hearth.clients.admin`, `hearth.realm.admin`, `hearth.agents.admin`) that user holds. A refused
call answers `403` with `"error_description": "the target user holds admin permissions the caller
lacks"`, and `503` when the target's permissions cannot be resolved. A user's admin permissions
include those it holds only through an organization-scoped role or grant. The rule covers:

- modification: `PATCH`/`DELETE /admin/users/{id}`, the `disable` operation of `POST /admin/users/bulk` (a batch naming any such user is refused
  whole), `PATCH /admin/realms/{realm_id}/users/{user_id}/required-actions`, SCIM `/Users` (under either SCIM base URL);
- demotion: `DELETE /admin/assignments/{id}` (for a group assignment, every member of the group
  and of groups nested in it), `DELETE /admin/groups/{id}/members/{member_id}`,
  `DELETE /admin/groups/{id}`, `DELETE /admin/users/{id}/permissions/{permission}`,
  `DELETE /admin/organizations/{id}/members/{user_id}/roles/{role_name}`;
- everything that gives a user something: `POST /admin/users/{id}/roles`,
  `POST /admin/users/{id}/permissions`, `POST /admin/organizations/{id}/members/{user_id}/roles`,
  `POST /admin/groups/{id}/roles` (every user the group holds at any depth) and
  `POST /admin/groups/{id}/members` (the user, or every user the added group holds at any depth).
  The `error_description` is `"this changes what a stronger administrator holds; an administrator
  with hearth.admin has to make this change"`;
- sessions and consents: `GET /admin/users/{id}/sessions`, `DELETE /admin/sessions/{id}`,
  `GET /admin/users/{id}/consents`, `DELETE /admin/users/{id}/consents/{client_id}`;
- organizations: `DELETE /admin/organizations/{id}` and SCIM `DELETE /Groups/{id}` (every member
  of the organization), and SCIM `POST /Groups`, `PUT`/`PATCH /Groups/{id}` (every member the
  change adds or removes). Leaving an organization strips the admin permissions a user holds only in it;
- a new slug for a group: `PATCH /admin/groups/{id}` (every user the group holds at any depth);
- role definitions: `PATCH /admin/roles/{id}`, `DELETE /admin/roles/{id}`, when the change removes an admin permission from the role's effective set — by
  replacing its permissions or parents, by deleting it, or by renaming it. Every holder is checked: users assigned the role or a role that
  inherits from it, members of groups assigned one, and users holding one as an extra
  organization role. An edit that only adds permissions or parents is refused only when it would take a
  holder who outranks the caller over a token limit (100 permissions, 50 roles), with the same
  `error_description` as above. What the edit takes away is not counted off.
  A role without admin permissions is shared: whoever manages roles may take permissions from it or
  delete it, also while a stronger administrator holds it.

A role that was taken out of `hearth.yaml`, or that holds a permission taken out of it, counts with
everything on its record when an admin without `hearth.admin` gives it to somebody or makes it a
parent. It works again when it returns to the file.

A chain of parent roles, and of nested groups, is at most 10 levels deep. A request that would make
a longer one answers `413 resource_exhausted`. A chain that is already longer can still be changed,
as long as it does not grow.

`DELETE /admin/roles/{id}` answers `409 role_in_use` while the role is referenced (assignments,
child roles, extra organization roles); `?cascade=true` removes those references atomically with
the role. A user's organization-scoped admin permissions include those granted in an organization
it is not a member of, since permission resolution honours them.

A check that affects many users resolves only the users who can out-rank anyone: it enumerates
once the realm's admin holders (holders of any role granting an admin permission — directly,
through a group or an inherited role, or as an extra organization role — and direct grantees of
one), and every other affected user passes at the cost of a set lookup, so deleting a
5 000-member organization takes about a second. The bounds fail closed with `503` rather than
half-check: 100 000 affected users, 10 000 admin holders in the realm, and 50 000 permission
resolutions (one per admin holder plus one per organization it belongs to). `hearth.admin` skips
the walk. The web
console admits only `hearth.admin`, so the rule holds there by construction. `hearth.yaml`
reconciliation (`roles:`) is operator-authoritative and is not subject to it. When a reload takes
holders of a changed role over a token limit, the log says how many users get no tokens, and the limit.

**Your own operator account.** An operator, a user with `hearth.admin` in the system realm, cannot
delete or disable their own account, and cannot take away their own `hearth.admin`, for example by
deleting the group it comes from. `PATCH`/`DELETE /admin/users/{id}` and the `disable` operation of
`POST /admin/users/bulk` answer `409 own_account`, SCIM answers `409`; the console shows the reason.
Let another operator make the change. When two operators remove each other at the same moment, one of
them stays and the other request gets `403`; in a cluster this holds once every node runs a version
that has it. Keep at least two operators, so that one can help when the other loses their access.
If no operator can sign in, [create a new one on the host](./disaster-recovery.md#no-administrator-can-sign-in).

The limits on the size of a token (100 permissions, 50 roles, 50 groups) do not close the console to an
operator, but an operator over one of them gets no access token. An operator in more than 1,000 groups
is locked out of the console too, until another operator takes them out of some.

### List users

`GET /admin/users`

Returns a paginated list of users, in user-ID order. To read every user, follow `next_cursor` until it is `null` or missing. The cursor names the last user of the previous page, so a user deleted or created during the walk does not make the walk skip another user.

With a field filter (`username`, `status`, `attr`), one request reads at most 10,000 users: the users of the realm, or with `status` only the users with that status. When it reaches that limit before the page is full, it answers the matches it found, possibly none, with a `next_cursor`. A short or empty page with a `next_cursor` is not the end: follow the cursor. An `email` filter reads one user through the email index.

A `cursor` that this endpoint did not return gets `400`. With `search`, the cursor is a decimal offset.

**Query parameters:**

| Parameter | Description |
|---|---|
| `cursor` | The `next_cursor` of the previous response |
| `limit` | Page size, 1–100 (default 20) |
| `search` | Search across email and display name using the [admin search grammar](admin-table-search.md) (substring by default; 1 or 2 characters match the start of the email; exact with `"…"`; glob with `*`/`?`, which needs 3 characters in a row or a start, else `400`) |
| `email` | Exact email match (case-insensitive) |
| `username` | Substring match on `display_name` (case-insensitive) |
| `status` | Status filter: `active`, `disabled`, or `pending_verification` (the answers use other names, see [Get user](#get-user)) |
| `attr` | Attribute filter — see below |

**Response:**

```json
{
  "items": [
    {
      "id": "<uuid>",
      "email": "alice@example.com",
      "display_name": "Alice Example",
      "status": "USER_STATUS_ACTIVE",
      "attributes": { "department": "engineering", "employee_id": "E-1234" },
      "created_at": 1715000000000000,
      "updated_at": 1715000100000000
    }
  ],
  "next_cursor": "<opaque-string-or-null>"
}
```

#### `?attr=key:value` — attribute filter

Filters users to those whose custom `attributes` map contains an exact match on a single key-value pair.

**Format:** `?attr=<key>:<value>`

- The split is performed on the **first colon only** — values may contain colons (e.g., ISO timestamps, URLs, URNs).
- Matching is **exact and case-sensitive**.
- Returns `400 Bad Request` if the parameter contains no colon separator.
- Only one attribute filter is supported per request.

**Examples:**

```bash
# Find users in the engineering department
GET /admin/users?attr=department:engineering

# Find users with a specific employee ID
GET /admin/users?attr=employee_id:E-1234

# Values can contain colons (split on first colon only)
GET /admin/users?attr=last_login:2026-05-20T00:00:00Z

# 400 Bad Request — no colon
GET /admin/users?attr=department
# → {"error": "invalid attr filter; expected key:value format"}
```

**Combining with other filters:**

`attr` can be combined with `email`, `username`, and `status` — all active filters are applied as AND conditions:

```bash
# Active engineering users
GET /admin/users?attr=department:engineering&status=active
```

**Performance note:** Attribute filters trigger a full scan of up to 10 000 user records. For realms with large user populations, consider keeping attribute cardinality low or batching lookups using `email` + `attr` together to narrow the scan early.

---

### Get user

`GET /admin/users/{id}`

Returns a single user record by UUID.

```json
{
  "id": "<uuid>",
  "email": "alice@example.com",
  "display_name": "Alice Example",
  "first_name": "Alice",
  "last_name": "Example",
  "status": "USER_STATUS_ACTIVE",
  "required_actions": ["UPDATE_PASSWORD"],
  "attributes": { "department": "engineering" },
  "created_at": 1715000000000000,
  "updated_at": 1715000100000000
}
```

`status` is `USER_STATUS_ACTIVE`, `USER_STATUS_DISABLED` or `USER_STATUS_PENDING_VERIFICATION`. `created_at` and `updated_at` are microseconds since the Unix epoch. `first_name`, `last_name`, `required_actions` and `attributes` are omitted from the response when they are empty. Possible values of `required_actions`: `VERIFY_EMAIL`, `UPDATE_PASSWORD`, `ENROLL_MFA`, `ENROLL_EMAIL_OTP`, `COMPLETE_PROFILE`.

---

### Create user

`POST /admin/users`

Creates a new user. Body fields: `email` (required), `display_name`, `first_name`, `last_name`, `attributes`. Send `display_name`, or a first or last name: Hearth then makes the display name from them. Any other field gets `422`.

The new user is active and has no password: [send a password email](#send-a-password-email), or use the [bulk import](#bulk-import) for a user who brings a password hash. To disable the user, update the `status` afterwards.

---

### Update user

`PATCH /admin/users/{id}`

Partially updates a user. Body fields: `email`, `display_name`, `first_name`, `last_name`, `status`, `attributes`, `clear_attributes`. All are optional; omitted fields are unchanged. `status` takes the names that the answers use, for example `"status": "USER_STATUS_DISABLED"`.

To update custom attributes, pass the full replacement map:

```json
{
  "attributes": {
    "department": "platform",
    "employee_id": "E-1234"
  }
}
```

Attributes are replaced atomically — the entire map is overwritten with the provided value. To keep a key, send it again: read the user first. To clear all attributes, pass `"clear_attributes": true`; an empty map (`"attributes": {}`) changes nothing. When the realm [requires an attribute](#schema-enforced-mode), the new map must hold it, and clearing is refused with `400`.

When `status` takes an account out of `pending_verification` for the first time and its address was
never verified, the password, second factors, passkeys and provider links set until then are removed,
and its open sessions and mailed links end. The response names what was removed in the header
`Hearth-Removed-Sign-In-Methods`, for example `password, provider_link`, and the audit log has a
`credential_changed` event with the same names. The person sets a new password with "forgot
password", or you [send a password email](#send-a-password-email). Without an email transport, set a
password on the user's edit page in the console, and tell only the owner: without mail, whoever signs
in first with that password sets up the second factor. That page offers it only for a user who has no way
to sign in, or whose methods the same save removes.

An account that you set back to `pending_verification` keeps its sign-in methods. An imported or
restored account that waits follows the rule above. An account that `hearth.yaml` declares is active
from the start and keeps its password.

---

### Delete user

`DELETE /admin/users/{id}`

Permanently deletes the user and cascades to their sessions, credentials, organization memberships, and email indexes.

---

### Send a password email

`POST /admin/users/{id}/password-email`

Emails the user a single-use link to choose a password. Use it after you create a user without a password, for example through `POST /admin/users` or SCIM. It needs `hearth.users.admin`, and the caller must outrank the user (the same ceiling as `PATCH`). The request has no body.

- A user with no password gets the `welcome` email. Its set-password link lives for the realm's `auth.token.set_password_token_ttl` (default `72h`).
- A user with a password gets the password reset email. Its link lives for `auth.token.password_reset_token_ttl` (default `30m`).

In a realm that does not allow `password` but allows `magic_link` or `passkey`, every user gets the `welcome` email with a link that signs in once and asks for no password. Where `magic_link` is off, the person sets up a passkey before the session starts. That link lives for `set_password_token_ttl`.

Otherwise the link opens the realm's reset page, `/ui/realms/{realm}/reset-password`, under `onboarding.base_url` (or the server's public URL). A new link replaces the user's earlier one. The request counts against the per-address reset limit, which self-service "forgot password" also uses: 3 links per 15 minutes.

**Response (200 OK):**

```json
{ "kind": "PASSWORD_EMAIL_KIND_SETUP" }
```

`kind` is `PASSWORD_EMAIL_KIND_SETUP` (the welcome email) or `PASSWORD_EMAIL_KIND_RESET` (the reset email).

**Error responses:**

| Status | Cause |
|---|---|
| `400` | The ID is not a UUID |
| `403` | The caller lacks `hearth.users.admin`, or the user outranks the caller |
| `404` | No such user in the realm |
| `409` | The realm allows sign-in only through a provider (`realms.<name>.auth.allowed_auth_methods`) |
| `429` | The per-address reset limit, or an outbound email cap (A-4, A-50) |
| `502` | The email transport refused the message |
| `503` | No email transport is configured |

SDKs: `sendPasswordEmail` (TypeScript), `SendPasswordEmail` (Go), `send_password_email` (Python). The console's **Send reset email** and bulk **Send invite** actions send the same emails.

---

### Bulk import

`POST /admin/users/import`

Creates one user for each entry in `users`: at least one entry and at most 10,000. The request body can be up to 16 MiB, so 10,000 entries with password hashes fit in one request. A request with more entries gets `400`, and a larger body gets `413`. The import checks the admin token before it reads the body. Each entry has these fields:

| Field | Required | Description |
|---|---|---|
| `email` | yes | The user's email address. |
| `display_name` | yes | The display name. |
| `first_name`, `last_name` | no | Default: empty. |
| `status` | no | `active` (the default), `disabled` or `pending_verification`. |
| `attributes` | no | A map of string attributes. |
| `password_hash` | no | A password hash from another system. See below. |

```json
{
  "users": [
    {
      "email": "ada@example.com",
      "display_name": "Ada",
      "password_hash": "$2b$10$..."
    }
  ]
}
```

**Rules of the realm.** An imported user follows the same rules as a user created with `POST /admin/users`: the user quota of the realm (`quotas.max_users`), the 90 days in which the address of a deleted user is reserved, the attribute definitions, and the default required actions. An entry that breaks a rule fails with an error in `results`, and the other entries are imported. The audit log names the administrator who sent the import.

**Password hashes.** `password_hash` is a PHC string in a format that sign-in verifies: bcrypt (`$2a$`, `$2b$`, `$2y$`), `$argon2id$`, `$scrypt$` or `$pbkdf2-sha256$`. Hearth stores the hash as it is, so the user signs in with their existing password. The first successful sign-in replaces it with an Argon2id hash. An entry without `password_hash` gets no password: send the user a password email (`POST /admin/users/{id}/password-email`).

The import refuses an entry when its hash:

- is in another format (for example unsalted MD5, or `$argon2i$`);
- is malformed;
- has a work factor above the import limit (see the table);
- is a PBKDF2 hash with a digest shorter than 16 bytes.

The import limits are:

| Format | Import limit |
|---|---|
| `$argon2id$` | 8 times the memory and 8 times the work of Hearth's default hash: `m` at most 155,648 (KiB), and `m` × `t` at most 311,296 (for example `m=65536,t=4` or `m=19456,t=16`); `t` at most 64, `p` at most 16 |
| bcrypt | cost 13 |
| `$scrypt$` | N × `r` × `p` at most that of `ln=17,r=8,p=1`, `r` at most 32, `p` at most 16 |
| `$pbkdf2-sha256$` | 1,200,000 iterations with a digest of up to 32 bytes, 600,000 with a digest of up to 64 bytes; a salt and a digest of at most 64 bytes |

When the realm's own Argon2id cost (`password_memory_cost` and `password_time_cost`, from the realm or from `auth`) is higher than one of these limits, the import also accepts Argon2id hashes up to that cost.

The error names the parameter and the limit. Import such a user without `password_hash`, and send the user a password email. The limit applies to new imports only: a user whose stored hash is above it still signs in, and a restore of a Hearth backup keeps every hash.

The check reads the hash only and runs no key derivation.

**Response (200 OK):**

```json
{
  "imported": 1,
  "failed": 1,
  "total": 2,
  "results": [
    {"email": "ada@example.com", "id": "0b6f...", "error": null},
    {"email": "bob@example.com", "error": "invalid input: password_hash: bcrypt cost 14 is above the import limit of 13; ..."}
  ]
}
```

An entry that fails gets an error in `results` and no user. The other entries continue. The response never contains a password hash.

---

### Export

`GET /admin/users/export`

Returns the users of the realm in one answer: a JSON object with `count` and `users`, or one user per line with `?format=ndjson`. Any other `format` gets `400`. The token needs `hearth.export` in addition to `hearth.users.admin` or `hearth.admin`. At most 10 exports per hour and administrator (`security.backup.export_rate_limit`).

It takes the filters `email`, `username`, `status` and `attr` of [list users](#list-users), combined with AND. Any other parameter, `search` included, gets `400`: an export never drops a filter silently.

---

### Required actions

`PATCH /admin/realms/{realm_id}/users/{user_id}/required-actions`

Adds or removes required actions on a specific user. The body uses a diff model — only the listed actions are changed; omitted ones are left as-is.

**Body:**

```json
{
  "add": ["VERIFY_EMAIL", "UPDATE_PASSWORD"],
  "remove": []
}
```

Both `add` and `remove` accept any combination of `VERIFY_EMAIL`, `UPDATE_PASSWORD`, `ENROLL_MFA`, `ENROLL_EMAIL_OTP`, and `COMPLETE_PROFILE`. Unknown action strings return `400`. Duplicates in `add` are silently ignored.

**Response (200 OK):** The updated user object (same shape as `GET /admin/users/{id}`).

**Error responses:**

| Status | Cause |
|---|---|
| `400` | Unknown action string or malformed body |
| `401` | Missing or invalid admin token |
| `404` | User or realm not found |

Each change emits an audit event. Assignments are logged as `RequiredActionAssigned`; removals as `RequiredActionRemoved`.

→ See [Required actions guide](required-actions.md) for realm-level defaults, the OIDC interception flow, and Keycloak migration notes.

---

---

## Organizations

### List organizations

`GET /admin/organizations`

Returns a page of organizations.

**Query parameters:**

| Parameter | Description |
|---|---|
| `cursor` | The `next_cursor` value from the previous page (a decimal offset) |
| `limit` | Page size, 1–100 (default 20) |

**Response:**

```json
{
  "items": [
    {
      "id": "<uuid>",
      "slug": "acme-corp",
      "display_name": "Acme Corporation",
      "status": "active",
      "member_limit": 500,
      "mfa_required": false,
      "attributes": { "crm_id": "SF-00123", "contract_tier": "enterprise" },
      "created_at": 1759363200000000,
      "updated_at": 1759363200000000
    }
  ],
  "next_cursor": "20"
}
```

`next_cursor` is `null` on the last page. `status` is `active`, `suspended` or `archived`.
`created_at` and `updated_at` are microseconds since the Unix epoch.

---

### Get organization

`GET /admin/organizations/{id}`

Returns one organization by UUID, in the same shape as a list item.

---

### Create organization

`POST /admin/organizations`

Body fields:

| Field | Required | Description |
|---|---|---|
| `slug` | ✅ | URL-safe identifier, 3–63 lowercase alphanumeric/hyphen chars. It cannot be changed later |
| `display_name` | ✅ | Human-readable name |
| `member_limit` | — | Maximum number of members (omit for no limit) |
| `mfa_required` | — | `true` requires MFA for every member. Default `false`. It can only tighten the realm policy. `400` when the realm's `mfa_methods` has no method that satisfies MFA |
| `attributes` | — | Key-value metadata map |

```json
{
  "slug": "acme-corp",
  "display_name": "Acme Corporation",
  "attributes": {
    "crm_id": "SF-00123",
    "contract_tier": "enterprise"
  }
}
```

Answers `201 Created` with the new organization.

---

### Update organization

`PATCH /admin/organizations/{id}`

Changes only the fields you send. Accepted fields: `display_name`, `status` (`active` or
`suspended`), `member_limit`, `mfa_required` and `attributes`. A request that sends `slug` is
refused with `400`, because the slug cannot change. Switching `mfa_required` on is refused with
`400` when the realm's `mfa_methods` has no method that satisfies MFA (`totp` or `webauthn`).

To replace the attribute map:

```json
{
  "attributes": {
    "crm_id": "SF-00456",
    "contract_tier": "growth"
  }
}
```

`attributes` replaces the whole map. To clear all attributes, send `"attributes": {}`. When the realm [requires an attribute](#schema-enforced-mode), the new map must hold it, so clearing is refused with `400`.

---

### Delete organization

`DELETE /admin/organizations/{id}`

Answers `204 No Content`. Deletes the organization and its membership records, pending
invitations and SCIM `externalId` mappings. The member users are not deleted.

---

### Organization members and invitations

These routes need `hearth.realm.admin` or `hearth.admin`. `role` is `owner`, `admin` or `member`.

| Method and path | What it does |
|---|---|
| `GET /admin/organizations/{id}/members` | Lists the members (`user_id`, `role`, `joined_at`), with `cursor` and `limit` |
| `POST /admin/organizations/{id}/members` | Adds a user of the realm. Body: `{"user_id": "<uuid>", "role": "member"}` |
| `PATCH /admin/organizations/{id}/members/{user_id}` | Changes the role. Body: `{"role": "admin"}` |
| `DELETE /admin/organizations/{id}/members/{user_id}` | Removes the member, with the roles that the user holds in this organization |
| `GET /admin/organizations/{id}/invitations` | Lists the invitations (`id`, `email`, `role`, `status`, `created_at`, `expires_at`) |
| `POST /admin/organizations/{id}/invitations` | Invites an address. Body: `{"email": "alex@example.com", "role": "member"}` |
| `DELETE /admin/organizations/{id}/invitations/{invitation_id}` | Revokes a pending invitation |

```bash
curl -X POST https://auth.example.com/admin/organizations/<org-id>/members \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "X-Realm-ID: $REALM_ID" \
  -H "Content-Type: application/json" \
  -d '{"user_id": "<user-id>", "role": "member"}'
```

An invitation goes out by e-mail. `email_sent` in the answer is `false` when no mail could be sent, for example because the realm has no mail settings. The answer never holds the link. The last owner of an organization can be neither removed nor given another role. A caller cannot change the membership of a user who holds an admin permission that the caller lacks (`403`).

### Extra organization roles

An organization member can hold extra roles that apply only inside that organization.

| Method and path | What it does |
|---|---|
| `GET /admin/organizations/{id}/members/{user_id}/roles` | Lists the member's extra role names (`{"items": [...]}`) |
| `POST /admin/organizations/{id}/members/{user_id}/roles` | Adds one. Body: `{"role_name": "<name>"}` |
| `DELETE /admin/organizations/{id}/members/{user_id}/roles/{role_name}` | Removes one |

Renaming a role keeps its holders; the list then shows the new name.

---

## Custom attributes

Custom attributes are arbitrary key-value string pairs stored on user and organization records. Use them for tenant-specific metadata (department, employee ID, CRM ID, contract tier, etc.) that Hearth's standard schema does not cover.

### Free-form mode (default)

When no `attribute_definitions` are configured for the realm, any well-formed key-value pair is accepted. Constraints apply to both users and organizations:

| Constraint | Limit |
|---|---|
| Keys per record | max 50 |
| Key length | max 64 bytes, non-empty |
| Key characters | ASCII alphanumeric, `.`, `_`, `-` only |
| Value length | max 1 024 bytes |
| Total map size | max 16 KiB (sum of all keys + values) |

### Schema-enforced mode

When `attribute_definitions.users` or `attribute_definitions.organizations` is declared in the realm YAML, the identity engine enforces additional rules:

- **Unknown keys rejected** — any key not listed in `attribute_definitions` returns `400 Invalid attribute`.
- **Required keys enforced on create** — attributes with `required: true` must be present when creating the record; omitting them returns `400`. A user attribute that also has `ask_user: true` may be missing: the user is created with the required action `COMPLETE_PROFILE` and fills in the value at the first sign-in.
- **Values checked against the type** — an `enum` rejects values not in `enum_values`, a `number` accepts only a number such as `3` or `-1.5` (not `1,000`), and a `boolean` accepts only `true` and `false`. The check covers every attribute in a create or update, so correct older values that do not fit before you change the attributes of that record.
- **Update semantics** — an update replaces the whole map, so a map without a required key returns `400`. With `ask_user: true`, it does so only when the user has the value already. An update that sends no `attributes` changes and checks nothing.

### Configuring attribute schemas

Declare schemas in `hearth.yaml` under each realm:

```yaml
realms:
  my-realm:
    attribute_definitions:
      users:
        - key: department
          label: Department
          type: string             # string | number | boolean | enum
          required: false
          description: "User's business unit"

        - key: employee_id
          label: Employee ID
          type: string
          required: true           # must be present on create and in each new map

        - key: tier
          label: Subscription Tier
          type: enum
          required: false
          enum_values:
            - free
            - pro
            - enterprise

      organizations:
        - key: crm_id
          label: CRM ID
          type: string
          required: false
          description: "Salesforce account ID"

        - key: contract_tier
          label: Contract Tier
          type: enum
          required: false
          enum_values:
            - starter
            - growth
            - enterprise
```

See `hearth.example.yaml` for a commented full example with all four type variants.

### Types

All values are stored as UTF-8 strings. The `type` field controls how the Admin UI renders the input and which values are accepted at create and update:

| Type | Admin UI input | Extra validation |
|---|---|---|
| `string` | `<input type="text">` | None beyond length limit |
| `number` | `<input type="number">` | Must be a number, such as `3` or `-1.5` |
| `boolean` | `<select>` | Must be `true` or `false` |
| `enum` | `<select>` | Value must be in `enum_values`. Without `enum_values`, every value is accepted |

---

## OAuth Applications

OAuth clients (applications) are managed under the `/admin/applications` prefix. Clients declared in `hearth.yaml` (via `realms.<name>.applications`) are also reflected here but MUST be edited in YAML — the API refuses mutations on YAML-managed clients.

### List applications

`GET /admin/applications`

Returns a paginated list of clients.

**Query parameters:**

| Parameter | Description |
|---|---|
| `cursor` | Opaque pagination cursor |
| `limit` | Page size, 1–100 (default 20) |

---

### Register application

`POST /admin/applications`

Creates a new OAuth client. Body fields:

| Field | Required | Description |
|---|---|---|
| `client_name` | ✅ | Human-readable name |
| `redirect_uris` | — | Allowed redirect URIs (required for `authorization_code` clients) |
| `grant_types` | — | Array: `authorization_code`, `client_credentials`, `refresh_token`, `urn:ietf:params:oauth:grant-type:device_code` |
| `token_endpoint_auth_method` | — | `client_secret_basic` or `client_secret_post` for a confidential client: Hearth generates the secret and returns it once, as `client_secret`. `private_key_jwt` needs `jwks`. Omitted: a public client. A caller-chosen `client_secret` is refused with `422`. |
| `access_token_authorization` | — | Authorization mode: `"EMBEDDED"` (default), `"INTROSPECTION"`, `"DECISION"` |
| `trust_level` | — | `"first_party"` or `"third_party"` (default); any other value gets `400`. `first_party` clients receive full roles, permissions, and groups claims in issued JWTs. `third_party` clients receive a minimal claim set and trigger the OAuth consent screen. |

The `access_token_authorization` field controls how resource servers resolve permissions for tokens issued to this client. See [Token Authorization Modes](rbac.mdx#token-authorization-modes) for semantics.

> **Security note:** Dynamic Client Registration (`POST /register`) refuses a body with `trust_level` and always stores `"third_party"`. Only a caller with `hearth.admin` can grant `"first_party"` trust via this endpoint.

**First-party apps need `hearth.admin`.** A first-party app gets the full permissions of everyone who signs in to it, without a consent screen. So creating one, making an app first-party, and changing, deleting or regenerating the secret of one need `hearth.admin`; other callers get `403`. `hearth.clients.admin` is enough to manage third-party apps and to read all apps.

```bash
curl -X POST https://auth.example.com/admin/applications \
  -H "Authorization: Bearer <admin_token>" \
  -H "X-Realm-ID: <realm_uuid>" \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "Billing Service",
    "grant_types": ["authorization_code"],
    "redirect_uris": ["https://billing.example.com/callback"],
    "access_token_authorization": "DECISION"
  }'
```

Returns the created client object with a generated `client_id`.

---

### Get application

`GET /admin/applications/{id}`

Returns a single client by UUID.

---

### Update application

`PATCH /admin/applications/{id}`

Updates a client. All fields are optional; omitted fields are unchanged. An application that is
declared in `hearth.yaml` answers `409` and does not change: edit the file instead.
`PUT` on this path returns **405 Method Not Allowed**.

| Field | Description |
|---|---|
| `client_name` | New display name |
| `redirect_uris` | Replacement redirect URI list. An empty list is refused with `400` for a client whose grant types need a redirect URI. |
| `grant_types` | Replacement grant-type list. An empty list is refused with `400`. |
| `backchannel_logout_uri` | Back-channel logout URI; `null` clears it. The client gets a signed logout token there each time one of its sessions ends: a sign-out, an administrator revoking it, or the user being disabled or deleted. When a sign-in ends, every app that the user opened from it is signed out and gets its token. Suspending a realm sends none. A client that cannot be reached, or that answers `408`, `429` or `5xx`, gets the same token again after 2, 10 and 30 seconds; it can see one token more than once |
| `frontchannel_logout_uri` | Front-channel logout URI; `null` clears it |
| `post_logout_redirect_uris` | Replacement post-logout redirect list. Each entry is validated by the same rules as `redirect_uris` (absolute; `https`, or `http` for loopback; native custom schemes; no fragment; no wildcard); an invalid entry is refused with `400`. |
| `token_exchange_clients` | Replacement list of the `client_id` values that may exchange a token of this client. Empty by default; the client itself may always do so. An agent is listed by its agent ID |
| `require_consent` | Whether to show the OAuth consent screen. It follows `trust_level`: a third-party client always shows it, so `false` gets `400` there, and a first-party client never does |
| `access_token_authorization` | `"EMBEDDED"`, `"INTROSPECTION"`, or `"DECISION"` (lower case works too). Any other value is refused with `422`. |
| `trust_level` | `"first_party"` or `"third_party"`, or the proto names `"CLIENT_TRUST_LEVEL_FIRST_PARTY"` and `"CLIENT_TRUST_LEVEL_THIRD_PARTY"`. Any other value gets `400`. `first_party` clients receive full roles, permissions, and groups claims in issued JWTs. `third_party` clients receive a minimal claim set and trigger the OAuth consent screen. |

```bash
# Switch a client to decision mode
curl -X PATCH https://auth.example.com/admin/applications/<client_uuid> \
  -H "Authorization: Bearer <admin_token>" \
  -H "X-Realm-ID: <realm_uuid>" \
  -H "Content-Type: application/json" \
  -d '{"access_token_authorization": "decision"}'
```

---

### Delete application

`DELETE /admin/applications/{id}`

Permanently deletes the client and ends its grants. Hearth refuses the client's access tokens, refresh tokens and unused codes from then on, as it does when you archive the client or a user withdraws the consent. An API that checks tokens itself, without introspection, accepts an access token until it expires.

---

### POST /oauth/authorize — per-request permission decision

`POST /oauth/authorize`

Per-request binary authorization decision for clients configured with `access_token_authorization: decision`. Resource servers call this endpoint to determine whether the bearer-token holder has a specific permission, resolved live against current RBAC state.

**Headers:**

| Header | Description |
|---|---|
| `Authorization: Bearer <access_token>` | Token issued to the end-user or service account |
| `X-Realm-ID: <realm_uuid>` | Realm to resolve permissions in |

**Request body (JSON):**

| Field | Required | Description |
|---|---|---|
| `permission` | ✅ | Permission string to check (e.g. `"docs.edit"`) |
| `organization_id` | — | Org UUID for org-scoped permission checks |
| `resource` | — | RFC 8707 resource URI for audience-scoped checks |

**Response 200:**
```json
{ "allowed": true }
```
or
```json
{ "allowed": false }
```

**Fail-closed:** Every failure path — missing bearer token, expired token, revoked session, resolution error — returns `{"allowed": false}` with HTTP 200. Only a valid, non-revoked token where the subject holds `permission` returns `{"allowed": true}`.

**Error:** Missing `permission` field returns `400 Bad Request`.

> This endpoint is intended for internal service-to-service calls. Do not expose it to public internet or browser clients.

---

## Realms

Realms are the top-level tenancy boundary in Hearth. They are **not created or modified through the Admin API** — they are declared in `hearth.yaml` and reconciled at startup. `POST /admin/realms` and `PATCH /admin/realms/{id}` both return `405 Method Not Allowed` with a message directing you to `hearth.yaml`.

The same holds for every setting of a realm. These requests return `405 Method Not Allowed` and change nothing: `PATCH /admin/realms/{id}/config`, `PATCH /admin/realms/{id}/branding`, and `PUT` and `DELETE /admin/realms/{id}/email-templates/{kind}`. `GET` on branding and email templates still shows the values in use.

To provision a realm:

1. Add an entry under `realms:` in `hearth.yaml`.
2. Restart Hearth (or send `SIGHUP` for a hot reload). The reconciler creates the realm on first startup.
3. To freeze a realm during an incident, suspend it with `POST /admin/realms/{id}/suspend`
   and reinstate it with `POST /admin/realms/{id}/unsuspend` (see [Suspend and unsuspend a
   realm](#suspend-and-unsuspend-a-realm)). Suspension is runtime state: `hearth.yaml` has no
   realm `status:` key, and reconciliation never clears a suspension, also not when the realm
   leaves the file and comes back.
4. To permanently delete a realm, remove it from `hearth.yaml` and restart. Hearth archives it automatically. Then call `DELETE /admin/realms/{id}` to purge the archived realm's data.

→ See [Configuration reference](configuration-reference.md#per-realm-fields) for the full `realms.<name>` YAML schema.

**Authentication:** Realm admin endpoints need a **system-realm** token — the system realm is the nil UUID, `00000000-0000-0000-0000-000000000000` — that carries `hearth.admin` or `hearth.realm.admin`, sent with that UUID as `X-Realm-ID`. An admin token of another realm reaches only its own realm: `GET /admin/realms` then lists that one realm.

On a running server, mint one in the admin console. Sign in at `/ui/admin/login` with an
operator-console account that holds the `realm.admin` role and open **API Tokens**
(`/ui/admin/api-tokens`). Choose a lifetime from 1 to 60 minutes (default 15) and confirm with your
password **and** your second factor: a current authenticator code, or a passkey that verifies you
(PIN or biometric — a touch alone is refused). An account with no second factor enrolled cannot
mint one. The token is shown once, on a page served with `Cache-Control: no-store`; copy it into
the shell that needs it:

```bash
read -rs SYSTEM_TOKEN            # paste the token from the console page
SYSTEM_REALM_ID=00000000-0000-0000-0000-000000000000
```

The token carries the operator's system-realm permissions (`hearth.admin` among them) and is bound
to a new session of its own, which expires with it: revoke that session (on your account's
sessions page, `/ui/account/sessions`, or with `DELETE /admin/sessions/{id}` and the nil
`X-Realm-ID`) to end the token early. The result page names the session. The issuance is recorded in the system
realm's audit trail (`token_issued`, actor = the operator, `issued_via: "admin console"`, the
lifetime and the token's `jti` — never the token). The session and the audit record are written
through the normal write path, so in cluster mode they replicate: mint on any node (a follower
forwards the writes to the leader) and the token then works against every node.

For a **stopped** store — the server is down, or the data directory is being rebuilt — mint one on
the host with `hearth admin token` instead. The command opens the data directory itself, so it
refuses while `hearth serve` holds the directory, and needs the same `HEARTH_MASTER_KEY` in the
environment as the server:

```bash
systemctl stop hearth
SYSTEM_TOKEN=$(hearth admin token --config /etc/hearth/hearth.yaml --user ops@example.com)
SYSTEM_REALM_ID=00000000-0000-0000-0000-000000000000
systemctl start hearth
```

`--user` names an operator-console account holding the `realm.admin` role. The token lives for `--ttl` (1 minute to 1 hour, default `15m`), is written to stdout only, and its issuance is recorded in the system realm's audit trail (`token_issued`, `issued_via: "hearth admin token"`). A cluster node's data directory is refused; see [System-realm tokens](./clustering.md#system-realm-tokens). In a `dev-endpoints` build running `--dev`, `POST /admin/bootstrap` returns such a token as `system_access_token`.

### List realms

```
GET /admin/realms?limit=N&cursor=C
```

Returns a page of realm records. A realm whose [trust policy](./api-reference.md#trust-policies)
limits the operators is in the list too.

```bash
curl -s \
  -H "Authorization: Bearer $SYSTEM_TOKEN" \
  -H "X-Realm-ID: $SYSTEM_REALM_ID" \
  http://127.0.0.1:8420/admin/realms | jq .
```

**Response:**

```json
{
  "items": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "name": "my-realm",
      "status": "REALM_STATUS_ACTIVE",
      "config": {},
      "created_at": 1720000000000000,
      "updated_at": 1720000000000000
    }
  ]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `id` | string (UUID) | Realm identifier |
| `name` | string | Realm slug (URL-safe name used in `/realms/{name}/…` routes) |
| `status` | string | `"REALM_STATUS_ACTIVE"` or `"REALM_STATUS_SUSPENDED"`. Archived and in-progress-deletion realms also appear as `"REALM_STATUS_SUSPENDED"` — the internal archived state is tracked server-side only. |
| `config` | object | Per-realm overrides (session TTL, Argon2 cost). Empty object means server defaults apply. |
| `created_at` / `updated_at` | integer | Unix epoch in microseconds |

`next_cursor` is missing on the last page.

### Get realm

```
GET /admin/realms/{realm_id}
```

Returns a single realm by UUID. The `{realm_id}` must be a UUID; slugs are not accepted here.

```bash
curl -s \
  -H "Authorization: Bearer $SYSTEM_TOKEN" \
  -H "X-Realm-ID: $SYSTEM_REALM_ID" \
  http://127.0.0.1:8420/admin/realms/550e8400-e29b-41d4-a716-446655440000 | jq .
```

| Status | Meaning |
|--------|---------|
| `200` | Realm found — body is a single Realm object |
| `404` | Realm not found |

### Suspend and unsuspend a realm

```
POST /admin/realms/{realm_id}/suspend
POST /admin/realms/{realm_id}/unsuspend
```

The incident-response freeze control. Suspending a realm makes every token it issued stop
validating (including tokens issued before the suspension), revokes its sessions and refuses
new logins until it is reinstated. Unsuspend restores service; users sign in again.

- **Caller:** a system-realm admin holding `hearth.realm.admin` or `hearth.admin`, with
  `X-Realm-ID` set to the system realm. A tenant realm's own admins may not suspend or
  reinstate it. The target realm's cross-realm trust policy applies, as for every other
  `/admin/realms/{id}/*` crossing.
- **The system realm cannot be suspended** (`403`).
- **Archived or deleting realms do not move** (`409`, `HEARTH_REALM_ARCHIVED`): only
  reappearing in `hearth.yaml` brings an archived realm back. A realm that was suspended when it
  was archived comes back suspended: then unsuspend it.
- **A realm that a backup restore works on does not move** (`409`,
  `HEARTH_REALM_RESTORE_RUNNING`), and cannot be deleted, until the restore ends.
- **A realm whose `hearth migrate` import did not finish is not unsuspended** (`409`,
  `HEARTH_REALM_IMPORT_UNFINISHED`). Run the import again, or delete the realm.
- **Audited** in the target realm as `realm_updated`, attributed to the caller, with
  `previous_status` and `status` in the metadata.
- **Survives reloads:** YAML reconciliation (startup or `SIGHUP`) never clears a suspension. A
  realm that leaves `hearth.yaml` is archived, and Hearth remembers that it was suspended. A
  backup keeps this too. When the realm is in the file again, the log names it as still suspended.

```bash
curl -s -X POST \
  -H "Authorization: Bearer $SYSTEM_TOKEN" \
  -H "X-Realm-ID: $SYSTEM_REALM_ID" \
  http://127.0.0.1:8420/admin/realms/550e8400-e29b-41d4-a716-446655440000/suspend
```

| Status | Meaning |
|--------|---------|
| `200` | The realm, in its new status (`REALM_STATUS_SUSPENDED` / `REALM_STATUS_ACTIVE`) |
| `403` | Not a system-realm `hearth.realm.admin`, the target is the system realm, or the target's trust policy refuses the crossing |
| `404` | Realm not found |
| `409` | Realm is archived or being deleted |

### Move or copy the users of a realm

```
POST /admin/realms/{realm_id}/move-users
```

Moves or copies the users of this realm to another realm, at most 100 in one request. Use
[`hearth realm move-users` and `copy-users`](./config-migration.md#cross-realm-user-migration),
which send the requests until everybody is done.

| Field | Type | Description |
|-------|------|-------------|
| `destination` | UUID | The realm that gets the users |
| `copy` | bool | `true` leaves the users in the source realm. Default `false`: a move |
| `without_organizations` | bool | Copy nothing that belongs to an organization |
| `skip_existing` | bool | Go on without users whose address or ID exists in the destination |
| `after` | UUID | `next` of the previous answer. Omit it in the first request |
| `limit` | integer | Users in this request, at most 100 |

The answer has `done` (a number), `left` (users who stay in the source realm, each with the reason),
`not_copied` (what a user did not get), `organizations` (the pairs matched by slug) and `next`
(`null` when everybody was tried).

| Status | Meaning |
|--------|---------|
| `200` | The round is done. Read `left` and `next` |
| `403` | Not a system-realm `hearth.realm.admin`, or a realm's trust policy refuses the crossing |
| `404` | Realm not found |
| `409` | Nothing was moved: the source realm is in use (a move needs a suspended or archived realm), the destination is not active, users exist there already, a move to another realm is half way, or the server is or was a cluster node |

### Delete realm

```
DELETE /admin/realms/{realm_id}
```

**Only archived realms can be permanently deleted.** Active or suspended realms must first be removed from `hearth.yaml` and the server restarted; the reconciler archives them. Then call this endpoint to purge the data.

```bash
curl -s -X DELETE \
  -H "Authorization: Bearer $SYSTEM_TOKEN" \
  -H "X-Realm-ID: $SYSTEM_REALM_ID" \
  http://127.0.0.1:8420/admin/realms/550e8400-e29b-41d4-a716-446655440000
```

| Status | Meaning |
|--------|---------|
| `204` | Realm permanently deleted |
| `403` | Not your realm, or the target realm has a [trust policy](api-reference.md#trust-policies) and none in force grants `hearth.admin` |
| `404` | Realm not found |
| `409` | Realm is not archived — remove it from `hearth.yaml` and restart first |

`GET` and `DELETE /admin/realms/{realm_id}`
apply the same realm-scope rule, trust policies included.

---

## Identity Providers (Federation)

Federation connectors (Google, GitHub, Apple, generic OIDC, SAML) are **not managed through the Admin API or Admin UI**. They are declared in `hearth.yaml` and reconciled at startup.

The Admin UI's **Identity Providers** page is a read-only inspection surface — it shows which connectors are active but does not allow adding, editing, or deleting them.

To manage federation providers:

1. Edit `realms.<name>.federation.providers` in `hearth.yaml`.
2. Reload: restart the server, or send `SIGHUP` for a hot reload.

→ See [Federation examples](hearth-yaml-examples/federation.md) for YAML configuration for Google, GitHub, Apple, SAML, and generic OIDC.
→ See [Configuration reference](configuration-reference.md#realmsnamefederation) for the full field reference.
