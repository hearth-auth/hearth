# Migrating from Auth0

This guide walks you through moving an existing Auth0 tenant to Hearth. Because Auth0 has no single-endpoint realm export (unlike Keycloak), you first assemble a migration bundle from several Management API calls, then import it with a single command.

> **Both the bundler and the importer are provided.** A reference Node.js bundler script lives at `examples/auth0-migration-bundler/`. The Hearth importer is the `hearth migrate auth0` CLI command.

> **Runnable example:** `examples/auth0-migration/` contains a self-contained end-to-end example — a hand-authored sample bundle, annotated config, and a one-command `./run.sh` that migrates, boots Hearth, and verifies login + permissions + JWKS. Run it on a clean checkout to confirm the migration pipeline works before using your own bundle.

---

## Conceptual mapping

| Auth0 concept | Hearth equivalent | Notes |
|---|---|---|
| **Tenant** | **Realm** | One Auth0 tenant maps to one Hearth realm. The tenant `name` becomes the realm name. |
| **Application** (client) | **Application** (OAuth client) | Exact `callbacks` (redirect URIs) and grant types map directly. The client ID changes. |
| **User** | **User** | Email, name, email-verified, and blocked status all import. A user with an unverified address verifies it at the first sign-in. |
| **Role** | **Role** | Auth0 roles become Hearth RBAC roles. Assignments are preserved. See [Role names](#role-names). |
| **Organization** | **Organization** | Auth0 organizations import with their member lists. Every user is a plain member; the report names the roles that each one had. |
| **Connection** (Google, SAML, social) | **Federation provider** (`realms.<name>.federation.providers`) | Google, GitHub, Apple, any OIDC provider, and SAML 2.0 IdPs. Providers are declared in `hearth.yaml`, not imported — see [How to Configure Federation](federation.md). AD/LDAP connections are not available. |
| **Actions / Rules / Hooks** | Not applicable | Hearth uses a built-in auth policy engine instead. |
| **MFA factors** | Not migrated | Auth0 does not export TOTP secrets; users must re-enroll. |

---

## Step 1 — Assemble the migration bundle

Auth0 does not provide a single export endpoint. You must call several Management API endpoints and merge the results into a bundle JSON. A reference Node.js script at `examples/auth0-migration-bundler/` does this automatically.

### Prerequisites

- Auth0 Management API access (Machine-to-Machine application with `read:users`, `read:clients`, `read:client_keys`, `read:organizations`, `read:roles` scopes)
- Node.js 22 or later

### Run the bundler

```bash
cd examples/auth0-migration-bundler/
npm install

AUTH0_DOMAIN=your-tenant.auth0.com \
AUTH0_CLIENT_ID=<m2m-client-id> \
AUTH0_CLIENT_SECRET=<m2m-client-secret> \
INCLUDE_SECRETS=1 \
  node bundle.mjs > auth0-bundle.json
```

The bundle goes to stdout and the progress messages to stderr. `INCLUDE_SECRETS=1` puts the client secrets into the bundle and needs the `read:client_keys` scope. Without it, the import refuses every confidential application. The file then holds secrets and all user data: keep it safe and delete it after the import.

The script calls:
- `GET /api/v2/users` (paginated, with credential export if enabled)
- `GET /api/v2/clients`
- `GET /api/v2/organizations` + members + member role assignments per org
- `GET /api/v2/roles` + role assignments per role

The resulting `auth0-bundle.json` has this shape:

```json
{
  "tenant": { "name": "your-tenant", "id": "<optional-uuid>" },
  "users": [ ... ],
  "clients": [ ... ],
  "organizations": [ ... ],
  "roles": [ ... ]
}
```

### Credential export note

Auth0 only exports password hashes if you have the **bulk user export** feature enabled and have contacted Auth0 support to include `custom_password_hash`. Without this, users will be imported without a password credential and must set a new password: they choose **Forgot password** on the sign-in page. Hearth sends no mail on its own, so tell these users, and set up [email delivery](configuration-reference.md) first.

The `custom_password_hash` field follows Auth0's bulk-import shape. Hearth imports bcrypt hashes natively and verifies them without re-hashing. On the user's next successful login, Hearth transparently upgrades the credential to Argon2id.

---

## Step 2 — Dry-run validation

Validate the bundle against Hearth's importer before writing any data:

```bash
hearth migrate auth0 \
  --file auth0-bundle.json \
  --dry-run
```

The printed report shows:
- Tenant name resolved from the bundle
- Users found, imported, and skipped (with skip reasons — e.g., no email address, unsupported credential algorithm)
- OAuth clients found and imported
- Organizations and member assignments
- Roles created and assigned

A dry run does the whole import in a temporary directory and deletes it, so the report has the same notes as the real import. It does not need or look at your data directory.

---

## Step 3 — Import

`--data-dir` opens the store as production does, so `HEARTH_MASTER_KEY` must be set to the
same stable value the server will run with; the command refuses to run without it.

When the server has a key-encryption key, give the same key to the import: set `HEARTH_KEK`, or
pass `--config /etc/hearth/hearth.yaml` when `security.key_encryption_key` is in that file.

```bash
hearth migrate auth0 \
  --file auth0-bundle.json \
  --data-dir /var/lib/hearth
```

**Optional flags:**

| Flag | Purpose |
|---|---|
| `--realm <uuid>` | Force the realm to a specific UUID instead of the tenant's `id` field (or a fresh UUID). Useful for predictable realm IDs that your apps reference. |
| `--config <path>` | Read `security.key_encryption_key` and the password costs (`password_memory_cost` and `password_time_cost`, from `auth` or from the entry in `realms` with the name of the imported realm) from this `hearth.yaml`. A higher Argon2id cost raises the [import limit](./admin-api.md#bulk-import). `HEARTH_KEK` takes precedence for the key. |
| `--dry-run` | Validate without writing. |

An import that stops half way is not live: the realm stays suspended until the last record is written. Run the same command again. It deletes the unfinished realm and imports everything from the start. If you suspended the realm in the meantime, it is still suspended after the import: unsuspend it to open it. To give up the import instead, take the realm out of `hearth.yaml`, reload Hearth and delete the realm. The unfinished realm cannot be unsuspended (`409`, `HEARTH_REALM_IMPORT_UNFINISHED`). It never deletes another realm: when a finished import or any other realm has the name, the command stops, names the realm and writes nothing.

The command ends with exit code 1 when a user, an application or a role assignment in the file failed. The rest is imported, and the warnings name each failure.

---

## What the importer handles

The Auth0 importer (`src/identity/migration/auth0.rs`) processes:

- **Tenant** → realm name and optional realm UUID
- **Users** — email, given name, family name, nickname, email-verified flag, blocked (→ `UserStatus::Disabled`)
- **Password credentials** — bcrypt hashes via `custom_password_hash` are passed through as PHC strings and verified natively. Unsupported algorithms, and hashes above the [import limit](./admin-api.md#bulk-import) such as bcrypt with a cost above 13, are noted in the report; those users import without a credential. Send them a password email.
- **Auth0 user IDs** — when the `user_id` is a valid UUID (e.g. `550e8400-e29b-41d4-a716-446655440000`), it is preserved as the Hearth `UserId`. Non-UUID IDs (e.g. `auth0|abc123`, `google-oauth2|...`) generate a fresh UUID — record the mapping if you need to correlate.
- **OAuth clients** — exact redirect URIs (`callbacks`; the report names each one with a wildcard, which is left out), grant types, public/confidential designation, trust level (`is_first_party`)
- **Roles** — created in the Hearth RBAC engine; assignments to users are preserved
- **Organizations** — created as Hearth Organizations; member lists are applied, without the per-member roles

Three things to know before you switch traffic:

- **The imported realm requires MFA**, like a realm in `hearth.yaml`. A user without a second factor sets one up at the first sign-in. When the server can send mail, the user first enters a code sent to the address of the account. Set `realms.<name>.auth.mfa_required: false` to opt out.
- **A user with `email_verified: false` or no `email_verified`** must verify the address at the first sign-in. Set up [email delivery](configuration-reference.md) first.
- **An application is first party only when the bundle says `"is_first_party": true`.** The report lists these applications: they show no consent page. Every other application is imported as third party: users see a consent page, and its tokens carry no roles and no permissions except `tool.*` ones, whatever scopes it requests. Set each of your own applications that reads roles or permissions from the token to `first_party`. A bundle from an older version of the bundler script does not have the field; create the bundle again, or change the trust level in the admin console or the admin API.

### Role names

A Hearth role name has only letters, digits, `.`, `_` and `-`. The import writes `-` for every other character and names each changed role: `Billing Admin` becomes `Billing-Admin`. An imported role has no permissions until you give it some.

The import stops before it writes anything when a role has the name of a built-in Hearth role, such as `realm.admin`, or when two roles would get the same name. Rename these roles in the file.

### Applications

The client ID of an application changes. The report lists the old and the new client ID of each application: put the new one into the configuration of the application. Every imported application must use PKCE. For an application that cannot, set `require_pkce` to `false` after the import. The report also names the settings that are not imported.

### Service applications

An application that asks for tokens in its own name (`client_credentials`) must name a scope, for example `scope=openid`. Without one, a third party application gets `invalid_scope`. Your own service can also become `first_party`: then the request works without a scope. The report lists these applications.

---

## Step 4 — Start Hearth

```yaml
# hearth.yaml
storage:
  data_dir: /var/lib/hearth

oidc:
  issuer: "https://auth.example.com"
```

```bash
hearth serve -c hearth.yaml
```

Verify the server is ready (storage engine up, WAL replay complete):
```bash
curl http://127.0.0.1:8420/readyz
# → {"status":"ready","storage":"ok"}
```

### Create the first administrator

An import into a new data directory leaves the setup page open. Start Hearth and open
`https://auth.example.com/ui/setup?token=<token>`. The token is in the file `.setup_token` in the
data directory. The setup page closes when the first administrator exists, and a later import does
not open it again.

When the import was made by an older version of Hearth, there may be no `.setup_token` file and
no administrator. Stop the server and run `hearth admin create`, see
[No administrator can sign in](disaster-recovery.md#no-administrator-can-sign-in).

This administrator signs in at `/ui/admin/login` and manages every realm in the console.

The admin API commands in this guide need a token of the imported realm itself. A user of that realm
with the role `realm.admin` gets one by signing in to a first party application. A token from the
console page **API Tokens** belongs to the system realm: these commands answer `401` to it. The
migration report shows the realm ID for the `X-Realm-ID` header.

---

## Step 5 — Post-migration checklist

### Verify user count

The migration report shows the number of imported users. The console lists them at
`/ui/admin/realms/<realm-name>/users`.

Users without an email address in Auth0 are skipped — the migration report counts them.

### Test a login

Confirm at least one password-credential user can authenticate by navigating to the
**realm-scoped** login UI — substitute the realm name from your bundle's `tenant.name`
(e.g. `acme-corp`):

```
http://127.0.0.1:8420/ui/realms/<realm-name>/login
```

Sign in with a known user's email and password. This is the path that exercises the
imported bcrypt hash; `/ui/admin/login` is a different page for Hearth's own
system-realm administrators and will **not** accept a migrated tenant user.

Also confirm a **wrong** password is rejected. A login check that only tries the
correct password cannot distinguish "the credential migrated" from "the server
accepts anything".

> **Note:** Hearth does not support the Resource Owner Password Credential grant
> (`grant_type=password`) — it was removed and is offered at no token endpoint. All
> user logins go through the browser flow above or the authorization code flow.
> `examples/auth0-migration/verify.mjs` automates exactly these two checks.

### Verify the OIDC discovery document

Query the **realm-scoped** discovery document, not the server root:

```bash
curl http://127.0.0.1:8420/realms/<realm-name>/.well-known/openid-configuration | jq .issuer
curl http://127.0.0.1:8420/realms/<realm-name>/.well-known/jwks.json | jq '.keys | length'
```

The `issuer` is `<oidc.issuer>/realms/<realm-name>`. Change the issuer in each application from `https://your-tenant.auth0.com/` to exactly this value.

> The server-root `/.well-known/openid-configuration` answers for the default issuer
> and returns 200 even when the migrated realm itself is unreachable — so it is not a
> valid check that the import succeeded. Use the realm-scoped path above.

### Update application configuration

Auth0 applications were configured with:
- **Domain:** `your-tenant.auth0.com`
- **JWKS URI:** `https://your-tenant.auth0.com/.well-known/jwks.json`
- **Token endpoint:** `https://your-tenant.auth0.com/oauth/token`

Replace all of these with Hearth equivalents:
- **Issuer:** `https://auth.example.com/realms/<realm-name>`
- **JWKS URI:** `https://auth.example.com/realms/<realm-name>/.well-known/jwks.json`
- **Token endpoint:** `https://auth.example.com/realms/<realm-name>/token`
- **Authorization endpoint:** `https://auth.example.com/realms/<realm-name>/authorize`

The addresses at the server root do not work for these applications: the JWKS there does not have the keys of the realm.

### Update redirect URIs

Confirm every application's redirect URIs are registered in Hearth. Edit via the admin UI at `/ui/admin/realms/<realm-name>/applications/<client-id>/edit`. The match is exact (scheme, host, port, path, no trailing slash variation).

### Update Auth0 Management API references

Any service that called Auth0's Management API (`/api/v2/users`, etc.) must migrate to Hearth's admin API. Refer to the Hearth API reference for equivalent endpoints.

### Plan MFA re-enrollment

Auth0 does not export TOTP secrets or WebAuthn credentials. Users who had MFA enabled in Auth0 must re-enroll their authenticator in Hearth. Announce the re-enrollment requirement to users before switching traffic.

### Verify role and organization assignments

Open a user in the console, or ask the admin API:

```bash
curl -H "Authorization: Bearer <admin-token>" \
  -H "X-Realm-ID: <realm-id>" \
  http://127.0.0.1:8420/admin/users/<user-id>/roles
```

Spot-check a representative set of users against the Auth0 role list.

---

## Out of scope

| Auth0 feature | Status in Hearth | Action required |
|---|---|---|
| **Federated connections** (Google OAuth, OIDC, SAML) | Not imported | Declare each connection as a provider in `hearth.yaml` under `realms.<name>.federation.providers` — see [How to Configure Federation](federation.md) |
| **AD / LDAP connections** | Not supported (LDAP removed in 3.0.0) | Import the directory's users, provision them over SCIM, or put an OIDC/SAML IdP in front of the directory and federate to it |
| **MFA factors** (TOTP, WebAuthn, SMS) | Not exported by Auth0 | Users must re-enroll after migration. Hearth has no SMS factor: SMS users enroll TOTP or a passkey. Email OTP does not satisfy a realm that requires MFA |
| **Actions / Rules / Hooks** | Not applicable | To add claims to tokens, set a claim profile (`realms.<name>.claims`, see the [configuration reference](configuration-reference.md)). To react to events such as a sign-in, use signed [webhooks](webhooks.mdx). Put other logic in your application |
| **Session tokens** | Not migrated | All users must log in again after switchover |
| **Social login identities** | Not imported | Configure the same provider (Google, GitHub, Apple) in `hearth.yaml`. Users' links to it are not imported. With the default `link_existing_accounts: confirm` (see [Account-linking policy](federation.md#account-linking-policy)), linking asks for the migrated account's local password or passkey, so a user who only ever signed in socially must reset their password before their first federated login |
| **Custom domains** | Configuration only | Configure `oidc.issuer` and TLS in `hearth.yaml`; no import needed |
| **Auth0 Marketplace integrations** | Not applicable | Evaluate Hearth webhook support for post-login event delivery |
| **Delta / incremental sync** | Not implemented | Re-run a full import for any incremental user additions before the cutover window |

---

## Rollback plan

Auth0 and the Hearth data directory are independent. To roll back:

1. Stop traffic to Hearth.
2. Route traffic back to Auth0.
3. Investigate and fix the issue.
4. Re-run `hearth migrate auth0 --file auth0-bundle.json --data-dir /var/lib/hearth` after clearing the data directory or using `--dry-run` to re-validate.
