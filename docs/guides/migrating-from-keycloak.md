# Migrating from Keycloak

**Audience:** operators moving an existing Keycloak deployment to Hearth.
**Goal:** Export a Keycloak realm, import it into Hearth, verify users and roles migrated correctly, and cut over application traffic.
**Time to complete:** 30–60 min for a typical realm; large realms (100 k+ users) may require additional time for the import step.

This guide walks you through moving an existing Keycloak deployment to Hearth. You will export your Keycloak data, import it into Hearth's embedded storage, verify the result, and update your application configuration.

:::note[Scope of this guide]
Keycloak realm exports produced by Keycloak 21 and later. The importer handles PBKDF2-SHA256 password credentials natively. Users with another hash are imported without a password and must set a new one. This includes PBKDF2-SHA512 and Argon2, the defaults of Keycloak 24 and later.
:::

:::tip[Runnable example]
`examples/keycloak-migration/` contains a self-contained end-to-end example — a committed sample export, annotated config, and a one-command `./run.sh` that migrates, boots Hearth, and verifies the result. Run it on a clean checkout to confirm the migration pipeline works before using your own export.
:::

---

## Conceptual mapping

Understanding the terminology difference is the first step. Hearth borrows the "realm" concept from Keycloak but uses it consistently across every feature.

| Keycloak concept | Hearth equivalent | Notes |
|---|---|---|
| **Realm** | **Realm** | Direct equivalent. One Hearth realm = one Keycloak realm. |
| **Client** | **Application** (OAuth client) | Same OAuth 2.0 semantics; Hearth calls them "applications" in the UI. |
| **Realm role** | **Role** | Roles are scoped to a realm. Client roles are not imported (see [Out of scope](#out-of-scope)). |
| **Role mapping** | **Role assignment** | The RBAC engine stores the same subject → role relationship. |
| **User** | **User** | Email, name, and status fields map directly. |
| **Group** | **Organization** (B2B) or **Group** (RBAC) | Keycloak groups used for access control become RBAC groups; groups used for B2B tenancy become Organizations. |
| **Identity provider (IdP federation)** | **Federation provider** (`realms.<name>.federation.providers`) | Google, GitHub, Apple, any OIDC provider, and SAML 2.0 IdPs (Hearth as SP). Providers are declared in `hearth.yaml`, not imported — see [How to Configure Federation](federation.md). LDAP user federation is not available. |
| **Authentication flow** | **Auth policy** (per-realm) | Hearth supports password, passkey, TOTP, and magic-link; custom SPI flows do not migrate. |
| **Client scope** | **Scope bundle** | Scope bundles are configured in `hearth.yaml`; they are not imported from Keycloak. |
| **Session** | **Session** | Existing sessions are not migrated — users must log in again after migration. |

---

## Step 1 — Export from Keycloak

### Full realm export

```bash
# Replace <realm> with your realm name
/opt/keycloak/bin/kc.sh export \
  --realm <realm> \
  --users realm_file \
  --file keycloak-export.json
```

For Keycloak running in Docker:
```bash
docker exec -it keycloak /opt/keycloak/bin/kc.sh export \
  --realm <realm> \
  --users realm_file \
  --file /tmp/keycloak-export.json

docker cp keycloak:/tmp/keycloak-export.json ./keycloak-export.json
```

:::warning[Important]
Use `--users realm_file` (not `--users different_files`) so that all users are included in the single export file. The importer expects the standard single-file format.
:::

---

## Step 2 — Dry-run validation

Before writing anything, validate the export against Hearth's importer to see what will be imported and catch any surprises:

```bash
hearth migrate keycloak \
  --file keycloak-export.json \
  --dry-run
```

The report printed to stdout shows:
- Realm name resolved from the export
- Number of users found, imported, and skipped (with skip reasons)
- Number of OAuth clients found and imported
- Realm roles found and created
- Any credential algorithm mismatches (users that will be imported without a password credential)

A dry run does the whole import in a temporary directory and deletes it, so the report has the same notes as the real import. It does not look at your data directory: it cannot tell you that a realm with this name is already there. When the export has no `id`, the realm ID in the report is an example.

---

## Step 3 — Import

Decide on a data directory. For a fresh deployment this is typically `/var/lib/hearth` (created automatically if it does not exist):

`--data-dir` opens the store as production does, so `HEARTH_MASTER_KEY` must be set to the
same stable value the server will run with; the command refuses to run without it.

When the server has a key-encryption key, give the same key to the import: set `HEARTH_KEK`, or
pass `--config /etc/hearth/hearth.yaml` when `security.key_encryption_key` is in that file.

```bash
hearth migrate keycloak \
  --file keycloak-export.json \
  --data-dir /var/lib/hearth
```

**Optional flags:**

| Flag | Purpose |
|---|---|
| `--realm <uuid>` | Force the realm to a specific UUID instead of using the one from the export. Useful when you need a predictable realm ID to match pre-configured applications. |
| `--config <path>` | Read `security.key_encryption_key` and the password costs (`password_memory_cost` and `password_time_cost`, from `auth` or from the entry in `realms` with the name of the imported realm) from this `hearth.yaml`. A higher Argon2id cost raises the [import limit](./admin-api.md#bulk-import). `HEARTH_KEK` takes precedence for the key. |
| `--dry-run` | Validate without writing (see Step 2). |

The command prints the same migration report as the dry run, but this time all records are written to the store.

An import that stops half way is not live: the realm stays suspended until the last record is written. Run the same command again. It deletes the unfinished realm and imports everything from the start. If you suspended the realm in the meantime, it is still suspended after the import: unsuspend it to open it. To give up the import instead, take the realm out of `hearth.yaml`, reload Hearth and delete the realm. The unfinished realm cannot be unsuspended (`409`, `HEARTH_REALM_IMPORT_UNFINISHED`). It never deletes another realm: when a finished import or any other realm has the name, the command stops, names the realm and writes nothing.

The command ends with exit code 1 when a user, an application or a role assignment in the file failed. The rest is imported, and the warnings name each failure: a user with the position in the file and the Keycloak ID, without personal data. The users that Keycloak makes for service accounts are not imported and are no failure.

---

## What the importer handles

The Keycloak importer (`src/identity/migration/keycloak.rs`) processes:

- **Realm** — name, ID, and basic configuration
- **Users** — email, given name, family name, email-verified flag, enabled/disabled status
- **Password credentials** — PBKDF2-SHA256 is preserved verbatim as a PHC string. Hearth verifies it natively without re-hashing. On the user's next successful login, Hearth transparently upgrades the credential to Argon2id. A hash with more than 1,200,000 iterations (600,000 when the digest is longer than 32 bytes) is above the [import limit](./admin-api.md#bulk-import): the user is imported without a password, and the report names the user. Send that user a password email.
- **Realm roles** — created and assigned to the users who held them in Keycloak
- **OAuth clients** — exact redirect URIs (see [Redirect URIs](#redirect-uris)), sign-in with the authorization code, service accounts, and confidential/public designation. The clients that Keycloak makes for itself (`account`, `admin-cli` and others) and SAML clients are not imported
- **Second factor** — an authenticator app (TOTP, SHA-1, 6 digits, 30 seconds, 20-byte secret) keeps working when the export contains its secret
- **Required actions** — `VERIFY_EMAIL`, `UPDATE_PASSWORD` and `CONFIGURE_TOTP` (see [Required Actions](#required-actions))

Four things to know before you switch traffic:

- **The imported realm requires MFA**, like a realm in `hearth.yaml`. A user without a second factor sets one up at the first sign-in. When the server can send mail, the user first enters a code sent to the address of the account. Set `realms.<name>.auth.mfa_required: false` to opt out.
- **A user whose e-mail address Keycloak does not mark as verified** (`emailVerified` is `false` or absent) must verify it at the first sign-in. Set up [email delivery](configuration-reference.md) first.
- **Users sign in with their e-mail address.** Usernames are not imported. The report counts the users whose username is not their address: tell them before you switch traffic.
- **Every client is imported as a third party application.** Its tokens carry no roles and no permissions except `tool.*` ones, whatever scopes it requests, and users see a consent page, also when the export says `"consentRequired": false`. The report lists the applications that had no consent page in Keycloak. After the import, set the trust level of your own applications to `first_party` in the admin console or the admin API. Do this for each application that reads roles or permissions from the token.

The command prints each user's required actions and credentials that it cannot carry over.

### Role names

A Hearth role name has only letters, digits, `.`, `_` and `-`. The import writes `-` for every other character and names each changed role: `Billing Admin` becomes `Billing-Admin`. An imported role has no permissions until you give it some.

The import stops before it writes anything when a role has the name of a built-in Hearth role, such as `realm.admin`, or when two roles would get the same name. Rename these roles in the file.

### Applications

The client ID of an application changes. The report lists the old and the new client ID of each application: put the new one into the configuration of the application. Every imported application must use PKCE. For an application that cannot, set `require_pkce` to `false` after the import. The report also names the settings that are not imported.

### Redirect URIs

Hearth accepts only exact redirect URIs. The import keeps these, and joins a relative one such as `/callback` with the client's `rootUrl` when that is a full address. It leaves out the others, such as `https://app.example.com/*`, and the report names each one. Add the exact address of the application in Hearth. An application with no redirect URI left is imported too, but nobody can sign in to it before you add one.

### Service applications

An application that asks for tokens in its own name (`client_credentials`) must name a scope, for example `scope=openid`. Without one, a third party application gets `invalid_scope`. Your own service can also become `first_party`: then the request works without a scope. The report lists these applications.

---

## Step 4 — Start Hearth

Point `hearth.yaml` at the populated data directory and start the server:

```yaml
storage:
  data_dir: /var/lib/hearth

oidc:
  issuer: "https://auth.example.com"   # Must match the issuer your apps expect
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

Work through this list before directing production traffic to Hearth.

### Verify users imported correctly

The migration report shows the number of imported users. The console lists them at
`/ui/admin/realms/<realm-name>/users`.

Compare the count against Keycloak. Users skipped during import appear in the migration report with a reason.

### Test a login

Confirm at least one password-credential user can authenticate by navigating to the
**realm-scoped** login UI — substitute the realm name from your export (the `realm`
field, e.g. `acme`):

```
http://127.0.0.1:8420/ui/realms/<realm-name>/login
```

Sign in with a known user's email and password. This is the path that exercises the
imported credential hash; `/ui/admin/login` is a different page for Hearth's own
system-realm administrators and will **not** accept a migrated tenant user.

Also confirm a **wrong** password is rejected. A login check that only tries the
correct password cannot distinguish "the credential migrated" from "the server
accepts anything".

> **Note:** Hearth does not support the Resource Owner Password Credential grant
> (`grant_type=password`) — it was removed and is offered at no token endpoint. All
> user logins go through the browser flow above or the authorization code flow.
> `examples/keycloak-migration/verify.mjs` automates exactly these two checks.

### Verify the OIDC discovery document

Query the **realm-scoped** discovery document, not the server root:

```bash
curl http://127.0.0.1:8420/realms/<realm-name>/.well-known/openid-configuration | jq .issuer
curl http://127.0.0.1:8420/realms/<realm-name>/.well-known/jwks.json | jq '.keys | length'
```

The `issuer` is `<oidc.issuer>/realms/<realm-name>`. Your applications must use exactly this
value as their issuer.

> The server-root `/.well-known/openid-configuration` answers for the default issuer
> and returns 200 even when the migrated realm itself is unreachable — so it is not a
> valid check that the import succeeded. Use the realm-scoped path above.

### Update redirect URIs in your applications

Keycloak's client admin URL is no longer relevant. For each OAuth application, confirm that the redirect URIs configured on the application in Hearth match what your app sends. Edit via:
- Admin UI: `/ui/admin/realms/<realm-name>/applications/<client-id>/edit`
- Admin API: `PATCH /admin/applications/<client-id>` with the `X-Realm-ID` header

### Rotate signing keys (recommended)

Keycloak and Hearth use different signing algorithms (Keycloak defaults to RS256; Hearth uses Ed25519). Because the algorithms differ, tokens issued by Keycloak are not valid in Hearth and vice versa. No key material is imported from Keycloak — Hearth generates a fresh Ed25519 key per realm on first startup.

Migrated clients receive EdDSA ID tokens. A relying party whose OIDC library only verifies RS256 ID tokens — common with applications built against Keycloak's default — needs its client switched with `id_token_signed_response_alg: RS256` (admin API, console or `hearth.yaml`); Hearth then provisions a per-realm RSA key and publishes it in the realm JWKS. Access tokens remain EdDSA.

Inform your application teams of the new JWKS endpoint:
```
GET /realms/<realm-name>/.well-known/jwks.json
```

The JWKS at the server root does not have the keys of a realm.

Any application that hard-codes or long-caches the Keycloak public key must be updated to fetch from the Hearth JWKS endpoint.

### Verify role assignments

Open a user in the console, or ask the admin API:

```bash
curl -H "Authorization: Bearer <admin-token>" \
  -H "X-Realm-ID: <realm-id>" \
  http://127.0.0.1:8420/admin/users/<user-id>/roles
```

Cross-check at least a representative sample of role assignments against Keycloak.

### Plan MFA re-enrollment

An authenticator app keeps working when the export contains its secret and it uses the settings that Hearth supports (TOTP, SHA-1, 6 digits, 30 seconds, 20-byte secret). Hearth does not import WebAuthn credentials, passkeys, recovery codes or any other kind of second factor. The import names each user who has one, and a user left without a second factor sets up a new one at the first sign-in. Tell these users before you switch traffic.

---

## SAML security behaviors

If your Keycloak deployment uses SAML — either as a Service Provider consuming upstream IdP assertions, or as an IdP serving SAML SPs — review the following table before configuring SAML connectors in Hearth. Several protections that Keycloak leaves configurable are enforced unconditionally by Hearth.

| Behavior | Keycloak | Hearth |
|---|---|---|
| **Decompression bomb protection** | Not enforced by default; HTTP-Redirect binding inflates without a byte ceiling | Not needed: Hearth accepts responses by form post only and never decompresses them |
| **Assertion expiry required** | Configurable; assertions without `NotOnOrAfter` are accepted by default | Enforced: assertions without `NotOnOrAfter` are rejected unconditionally. |
| **Audience/destination validation** | Validated against the `Host` request header (attacker-controllable) | Validated against `onboarding.base_url`. **Operators must set this in production** (see below). |
| **`want_assertions_signed`** | Configurable per IdP; enforcement is optional | Configurable per IdP connector (`want_assertions_signed: true`). When set to `true`, assertion-level signatures are required and the connector rejects unsigned assertions even if the outer `<Response>` is signed. |
| **Sign-in from the IdP's portal** | An unsolicited response is accepted | Off unless the connector sets `portal_sign_in: true`. Hearth then starts a sign-in of its own and never accepts the portal's message. |

### Operator action required: set `onboarding.base_url`

Audience and `Destination` validation compares the IdP's assertion against the SP's public URL. Without a configured base URL, Hearth falls back to the `Host` request header, which can be manipulated by a reverse proxy or an attacker. In production, always set:

```yaml
onboarding:
  base_url: "https://auth.example.com"
```

Hearth uses the same `onboarding.base_url` for emailed links (verification, password reset), so you may already have this set. If not, add it before enabling any SAML connector.

Keycloak operators may not be aware of this field because Keycloak anchors destination validation to the request host by default. Hearth treats the configured value as authoritative and ignores request headers entirely when it is set.

### YAML example — SAML IdP connector with hardened settings

```yaml
realms:
  my-realm:
    federation:
      providers:
        corp-saml:
          type: saml
          allow_new_users: true           # staff get an account at their first sign-in
          display_name: "Corporate IdP"
          entity_id: "https://idp.corp.example.com/metadata"
          sso_url: "https://idp.corp.example.com/saml/sso"
          idp_certificate_pem: |
            -----BEGIN CERTIFICATE-----
            <your IdP signing certificate>
            -----END CERTIFICATE-----
          want_assertions_signed: true    # require assertion-level XML-DSIG
          sign_authn_requests: true       # sign outbound AuthnRequests
```

---

## Out of scope

The following Keycloak features do not migrate automatically. They require manual configuration or are not yet implemented in Hearth.

| Keycloak feature | Status in Hearth | Action required |
|---|---|---|
| **Client roles** | Not imported | Recreate as realm roles manually if needed |
| **Groups** (used as RBAC containers) | Not imported | Recreate as Hearth RBAC groups in `hearth.yaml` |
| **Identity provider connectors** (Google, OIDC, SAML) | Not imported | Declare each connector in `hearth.yaml` under `realms.<name>.federation.providers` — see [How to Configure Federation](federation.md). Users' existing links to an upstream IdP are not imported. With the default `link_existing_accounts: confirm` (see [Account-linking policy](federation.md#account-linking-policy)), linking asks for the migrated account's local password or passkey, so a user who only ever signed in through the IdP must reset their password before their first federated login. |
| **LDAP / Active Directory user federation** | Not supported (LDAP removed in 3.0.0) | Import the directory's users, provision them over SCIM, or put an OIDC/SAML IdP in front of the directory and federate to it |
| **Custom authentication flows / SPI** | Not applicable | Hearth uses a built-in auth policy engine; SPI extensions do not port |
| **WebAuthn credentials, recovery codes** | Not imported | Users set up a second factor at the first sign-in |
| **Session tokens** | Not migrated | All users must log in again after switchover |
| **Custom themes** | Not imported | Recreate using Hearth's [theming system](https://github.com/hearth-auth/hearth/blob/main/docs/dev/THEME.md) |
| **Events / audit history** | Not imported | Hearth starts a fresh audit log on migration |
| **Client scopes** | Not imported | Recreate as [scope bundles](rbac.md) in `hearth.yaml` |

---

## Migration gaps

The importer skips four categories of Keycloak data that have no direct equivalent in Hearth's current data model. Each gap lists what Keycloak stores, why Hearth does not import it, and what to do after migration.

### Client roles

**What Keycloak stores:** Roles scoped to a specific client (application), exposed as `resource_access.<client>.roles` in the token.

**Why not imported:** Hearth uses realm-scoped roles only. There is no per-client role namespace. Client roles would conflict with or shadow realm roles of the same name across multiple clients.

**Workaround:** Recreate client roles as realm roles using a naming convention that encodes the client. For example, use `my-app.billing-admin` instead of `billing-admin` scoped to `my-app`. Assign those roles to the same users who held them in Keycloak. `GET /admin/roles` lists the role IDs:

```bash
curl -X POST \
  -H "Authorization: Bearer <admin-token>" \
  -H "X-Realm-ID: <realm-id>" \
  -H "Content-Type: application/json" \
  -d '{"role_id": "<role-id>"}' \
  http://127.0.0.1:8420/admin/users/<user-id>/roles
```

### Composite-role parent links

**What Keycloak stores:** Composite roles contain other roles; the parent-child composition is stored as a set of member role references on the parent.

**Why not imported:** Hearth maps roles directly to permission sets at token-issuance time rather than composing roles through inheritance trees. The flat `roles: string[]` and `permissions: string[]` JWT claims replace the need for role inheritance.

**Workaround:** Identify users who held composite roles in Keycloak. In Hearth, assign those users the equivalent leaf roles (already imported as realm roles) and map any additional permissions the composite parent granted via the admin UI:

1. Open **Admin → Realms → \<realm\> → Roles → \<role\> → Permissions**
2. Add the permission strings that the composite role previously implied
3. Assign the leaf roles to affected users as needed

### Groups

**What Keycloak stores:** Hierarchical containers of users, used for bulk role assignment and attribute propagation.

**Why not imported:** Keycloak groups serve two different purposes — access-control grouping (closer to Hearth RBAC groups) and B2B tenancy (closer to Hearth Organizations). The importer cannot safely infer which purpose each group served, so it skips all groups to avoid creating incorrect RBAC or Organization records.

**Workaround:** After migration, recreate groups based on their original purpose:

- Groups used for **access control** → create Hearth RBAC groups in `hearth.yaml` under `realms.<name>.groups`, then assign users
- Groups used for **B2B tenancy** → create Hearth Organizations via the admin UI or:

```bash
curl -X POST \
  -H "Authorization: Bearer <admin-token>" \
  -H "X-Realm-ID: <realm-id>" \
  -H "Content-Type: application/json" \
  -d '{"slug": "acme-corp", "display_name": "Acme Corp"}' \
  http://127.0.0.1:8420/admin/organizations
```

### Required Actions

**What Keycloak stores:** Required Actions (such as `VERIFY_EMAIL`, `UPDATE_PASSWORD`, `CONFIGURE_TOTP`, `TERMS_AND_CONDITIONS`) are flags on a user record that force the user to complete a specific step at next login.

The import carries over the actions that Hearth has. The user completes them at the first sign-in, before a session starts. The import names each user who has another action.

| Keycloak Required Action | After the import |
|---|---|
| `VERIFY_EMAIL` | The user verifies the address at the first sign-in. The same applies when `emailVerified` is `false` or absent. |
| `UPDATE_PASSWORD` | The user sets a new password at the first sign-in. |
| `CONFIGURE_TOTP` | The user sets up a second factor at the first sign-in, unless the import carried over a working authenticator app. |
| `TERMS_AND_CONDITIONS` | Not imported. No equivalent. Implement acceptance tracking in your application layer if required. |

---

## Update your application code

### TypeScript SDK

**Before (Keycloak JS Adapter):**

```typescript
import Keycloak from "keycloak-js";

const kc = new Keycloak({
  url: "https://keycloak.example.com",
  realm: "my-realm",
  clientId: "my-app",
});

await kc.init({ onLoad: "login-required" });

// RBAC — Keycloak adapter
if (kc.hasRealmRole("admin")) { ... }
if (kc.hasResourceRole("billing-admin", "my-app")) { ... }

// Token refresh
await kc.updateToken(60);
```

**After (Hearth SDK):**

```typescript
import {
  HearthClient,
  HearthApiClient,
  createHearth,
  createHearthAuth,
} from "@hearth-auth/sdk";
import { HearthProvider, useHasRole, useHasPermission } from "@hearth-auth/sdk/react";

// Server-side token verification
const client = new HearthClient({
  issuerUrl: "https://hearth.example.com/realms/<realm-slug>",
  audience: "https://api.example.com", // the `aud` your API accepts; default "hearth"
});
const claims = await client.verifyToken(accessToken);

// Browser-side RBAC — access token stays in memory via createHearthAuth;
// the refresh token goes to sessionStorage — see /docs/guides/browser-spa-tokens
const apiClient = new HearthApiClient({ baseUrl: "https://hearth.example.com", realmId: "<realm-slug>" });
const auth = createHearthAuth(apiClient, {
  clientId:    "<client_id>",
  redirectUri: "https://myapp.example.com/callback",
  hearthUrl:   "https://hearth.example.com",
  realmSlug:   "<realm-slug>",
});

// RBAC — each check verifies the token (cached JWKS), then reads its claims
const hearth = createHearth({
  baseUrl:   "https://hearth.example.com",
  realmId:   "<realm-slug>",
  issuerUrl: "https://hearth.example.com/realms/<realm-slug>",
  getToken:  () => auth.getAccessToken(),
});

if (await hearth.hasRole("admin")) { ... }
if (await hearth.hasPermission("billing.read")) { ... }

// Token refresh
const legacyClient = new HearthApiClient({ baseUrl: "https://hearth.example.com", realmId: "<realm-slug>" });
const tokens = await legacyClient.refreshTokens("<client_id>", refreshToken);
```

**React hooks — before (Keycloak):**

```tsx
// Keycloak — no official hook; typically wrapped manually
const isAdmin = keycloak.hasRealmRole("admin");
```

**React hooks — after (Hearth):**

```tsx
function AdminPanel() {
  const isAdmin = useHasRole("admin"); // HearthProvider must be mounted above
  return isAdmin ? <Admin /> : null;
}
```

### Go SDK

**Before (Keycloak Go middleware — common pattern):**

```go
import "github.com/Nerzal/gocloak/v13"

client := gocloak.NewClient("https://keycloak.example.com")

// Validate token against Keycloak introspect endpoint (network call on every request)
result, err := client.RetrospectToken(ctx, token, clientID, clientSecret, realm)
if !*result.Active {
    return errors.New("token invalid")
}

// Role check — requires fetching user info
userInfo, _ := client.GetRawUserInfo(ctx, token, realm)
```

**After (Hearth Go SDK):**

```go
import "github.com/hearth-auth/hearth/sdks/go/v6/hearth"

client := hearth.NewClient("https://hearth.example.com", "<realm-slug>",
    hearth.WithClientCredentials("<client_id>", ""),
    hearth.WithAudience("https://api.example.com"), // the `aud` your API accepts; default "hearth"
)

// Validate token against JWKS (full Ed25519/EdDSA local verification, `aud` included)
claims, err := client.VerifyToken(ctx, token)
if err != nil {
    // typed error, for example *hearth.TokenExpiredError
}

// Role and permission checks — no introspect call. Each verifies the token
// against the cached JWKS before reading a claim, so pass the request context.
if client.HasRole(ctx, token, "admin") { ... }
if client.HasPermission(ctx, token, "billing.read") { ... }
```

:::note[Audience is not the client ID]
Keycloak setups often put the client ID in `aud`. Every Hearth SDK checks an
access token's `aud` against a configured audience instead: `"hearth"` by
default, the audience Hearth mints when a client names no resource, or your
API's resource URI when it is registered as a protected resource. The client
ID is checked only on ID tokens.
:::

### Authorization model translation

Keycloak's UMA fine-grained authorization requires a network round-trip to the
policy enforcement point on every request. Hearth embeds all RBAC claims into
the JWT at issuance time:

| Keycloak pattern | Hearth equivalent |
|-----------------|-------------------|
| Realm role check via adapter | `await hearth.hasRole("role")` or `client.HasRole(ctx, token, "role")` |
| Resource role check | `await hearth.hasPermission("resource.action")` |
| UMA policy enforcement point | Local JWT claim — no PEP needed |
| `realm_access.roles[]` in token | `roles: string[]` claim |
| `resource_access.<client>.roles[]` | `permissions: string[]` claim |
| Group membership via `/userinfo` | `groups: string[]` claim in JWT |

## Update the discovery URL

Replace the Keycloak OIDC discovery URL with Hearth's:

```
# Keycloak
https://keycloak.example.com/realms/my-realm/.well-known/openid-configuration

# Hearth (use the realm name, not the UUID)
https://hearth.example.com/realms/<realm-name>/.well-known/openid-configuration
```

Any library that reads the discovery document (e.g., `openid-client`,
`passport-openidconnect`, Go's `coreos/go-oidc`) will auto-configure from the
new URL. The document at the server root is not the one of your realm: its keys do not verify the
tokens of your realm.

## Verify in staging

1. Deploy Hearth alongside Keycloak with the imported data
2. Sign in with a migrated user — verify tokens contain expected roles and groups
3. Check `GET /v1/me/permissions` returns the expected RBAC claim set
4. Run your existing integration test suite against the Hearth endpoints
5. Gradually route traffic using a feature flag or reverse-proxy weight

## Common issues

**"Token signature verification failed"**

Your application is still pointing at Keycloak's JWKS URL, or at the JWKS of the Hearth server
root, which does not have the keys of your realm. Update it to
`https://hearth.example.com/realms/<realm-name>/.well-known/jwks.json` (the realm name, not the UUID).

**"Role X not found after migration"**

Keycloak composite roles are not automatically decomposed into Hearth
permissions. Map them manually in the admin UI:
`Admin → Realms → <realm> → Roles → <role> → Permissions`.

**"User can't log in after migration"**

PBKDF2-SHA256 credentials are imported and verified natively — they do not require a
password reset. The report names the users whose password was not imported. If login fails, check:
- Whether the user enters the e-mail address: a Keycloak username does not work
- The user's account status (may be `inactive` if exported from Keycloak as disabled)
- Whether the user has a pending step: verify the address, set a password or set up a second factor

**"Client secret rejected"**

The export of step 1 has the client secrets, and each one works after the import together with the
new client ID of the application. Check that the application uses the new client ID. An export from
the Keycloak admin console masks the secrets: the import refuses those clients and names them.

---

## Rollback plan

Because the Hearth import writes to a separate data directory and Keycloak is unchanged, rollback is straightforward:

1. Stop traffic to Hearth.
2. Route traffic back to Keycloak.
3. Investigate the issue.
4. Delete the data directory of the import, fix the problem and run the import again.
