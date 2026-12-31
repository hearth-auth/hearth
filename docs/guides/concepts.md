# Hearth Concepts

**Audience:** backend developers who know OAuth 2.0 / OIDC basics and want to understand how Hearth's building blocks fit together before writing integration code.

If you want to skip straight to running commands, see [Getting Started](getting-started.mdx).

---

## Realms

A **realm** is a fully isolated tenant namespace. Every user, session, OAuth client, role assignment, and signing key belongs to exactly one realm. Data never crosses realm boundaries — every storage key is prefixed with the realm ID at the lowest layer, and every OIDC endpoint belongs to one realm, which its address names: `/realms/{name}/…`.

### When to use one realm vs. many

| Scenario | Recommendation |
|---|---|
| Single product, all users belong to you | One realm — let Hearth auto-create `default` by omitting `realms:` in `hearth.yaml` |
| B2B SaaS, users are your customers' employees | One realm per product environment; use **organizations** within the realm for per-customer isolation |
| Separate products with independent user bases and auth policies | One realm per product |
| Dev / staging / prod environments | One realm per environment — separate signing keys, separate rate limits |

Realms are declared in `hearth.yaml` and reconciled at startup. A realm absent from YAML is archived (soft-deleted) and visible in the Admin UI with an "Archived" badge. Use `hearth realm create` to generate a UUID offline without a running server.

### URL routing

A request names its realm in one of two ways: in the path, `/realms/{name}/…`, or with the header `X-Realm-ID: <uuid>`, which the admin API and the addresses without a realm in the path need. Hearth uses the realm to scope storage lookups, select the Ed25519 signing key, and check that the bearer token belongs to it. A token of another realm gets `401`.

Each realm's issuer is `{oidc.issuer}/realms/{name}`. See [Multi-tenancy routing in depth](#multi-tenancy-routing-in-depth).

---

## Claims-based RBAC

Hearth uses **claims-based RBAC**: permissions are resolved once at token-issue time and embedded directly in the JWT. Downstream services check `payload.permissions` locally — no network round-trip to Hearth at authorization time.

```
Request arrives at your API
        │
        ▼
  Verify JWT signature        ← one crypto op, no I/O
  against JWKS (cached)
        │
        ▼
  Read payload.permissions    ← array lookup, ~100ns
  ["billing.read", ...]
        │
        ▼
  Allow or deny               ← local decision, zero latency
```

### The tradeoff

Because permissions are baked into the token, an API that reads the token by itself keeps accepting the old permissions after you revoke a role, until the token expires and the user gets a new one. The default access token TTL is 15 minutes. Hearth's own admin access is the exception: every admin call also checks what the caller holds at that moment, so an administrator who loses an admin role is refused at the next call. For immediate revocation, revoke the user's refresh token via `POST /revoke`, authenticating as the client the token was issued to; this terminates the session and forces re-authentication. A client can revoke only its own tokens (RFC 7009 §2.1) — a token issued to another client is silently left alone.

### How roles, groups, and permissions compose

```
Permission   — fine-grained capability string: "billing.write"
     ↑
Role         — named permission bundle: "billing-admin" → [billing.read, billing.write]
     ↑
Assignment   — binds a role to a user or group, scoped to a realm or organization
     ↑
Group        — collection of users: "finance-team" → [user-a, user-b]
```

At token-issue time, Hearth resolves permissions in three passes:

1. Collect all roles assigned directly to the user (realm-scoped and org-scoped)
2. Collect all roles assigned to groups the user belongs to
3. Expand every role to its permission set, following `parents` transitively
4. De-duplicate and sort; embed as `roles`, `groups`, `permissions` in the JWT

Roles can declare `parents` — a child role inherits all parent permissions without repeating them in config.

### The JWT payload

```json
{
  "sub":         "0e459c89-a973-4495-a8de-57f9d9056249",
  "iss":         "https://auth.example.com/realms/acme",
  "aud":         "hearth",
  "iat":         1715000000,
  "exp":         1715000900,
  "roles":       ["billing-admin"],
  "groups":      ["finance-team"],
  "permissions": ["billing.read", "billing.write"],
  "oid":         "6f1d0c1e-3b9a-4c2e-9d7f-1a2b3c4d5e6f"
}
```

`roles` and `groups` carry names/slugs (not IDs) for readability in logs and SDK helpers. `permissions` is the authoritative surface your code checks. `oid` is set when the token was issued in the context of an organization.

### Scope bundles vs. RBAC permissions

OAuth scopes (`openid`, `profile`, `email`, `billing:manage`) and RBAC permissions are separate axes:

- **Scopes** are what the *OAuth client* requests — they select the profile claims that it gets, and a scope bundle limits which permissions it gets.
- **Permissions** are what the *user* is allowed to do — resolved from roles.

A scope bundle maps a scope string to a set of permissions. What a token carries depends on the `trust_level` of the application:

| Request | First-party application | Third-party application (the default) |
|---|---|---|
| Only OpenID Connect scopes, such as `openid profile` | All permissions of the user | No permissions |
| A bundle, such as `billing:manage` | Only the permissions of the requested bundles | The scope in `scope`, but only tool permissions (`tool.*`, `toolgroup.*`) in `permissions` |
| A bundle with a permission that the user does not hold | The scope is left out. The token carries the permissions of the other requested bundles, or none | The request fails with `invalid_scope` |

So an API that a third-party application calls checks the `scope` claim. An API that your own applications call checks `permissions`.

---

## Token lifecycle

```
  User authenticates
        │
        ▼
  POST /authorize  ──►  authorization code  (60-second TTL, single-use)
        │
        ▼
  POST /token      ──►  access token  (15-min TTL, signed JWT)
                   ──►  refresh token (7-day TTL, signed JWT, rotates on use)
        │
        │  access token expires
        ▼
  POST /token (grant_type=refresh_token)
        │
        ▼
  new access token + new refresh token
        │
        │  logout / revocation
        ▼
  POST /revoke  ──►  refresh token revoked, entire grant family invalidated
```

### Kinds of token

The `typ` in a token's header says what kind of token it is:

| Token | Header `typ` | Claim `token_type` |
|---|---|---|
| Access token, from every grant | `at+jwt` (RFC 9068) | `access` |
| Refresh token | `rt+jwt` | `refresh` |
| ID token | `JWT` | `id_token` |
| Capability token, for one approved tool call | `cap+jwt` | `capability` |

An API that verifies tokens itself must accept only `at+jwt`. A refresh token or an ID token is
signed with a key of the same realm, so a signature check alone does not tell them apart.
Hearth refuses a token whose header and claim do not match.

### Refresh token rotation

Every use of a refresh token issues a *new* refresh token and invalidates the old one. If a refresh token is presented a second time (i.e., a token was stolen and used in parallel), Hearth detects the reuse and revokes the **entire grant family** — all access and refresh tokens derived from that original login. This prevents silent session hijacking.

Rotation is not optional and has no fallback path. Every grant that mints a refresh
token — authorization code, step-up MFA, device code and password reset alike —
records a grant family and embeds its id in the token as `fid`. A refresh token that
carries no `fid` is **refused**, not served: the branch that used to honour one had
neither rotation, nor reuse detection, nor the client-authentication, DPoP and consent
gates, so a token minted before this behaviour shipped must re-authenticate rather than
be served under weaker guarantees.

A grant family also dies with the authority it was issued under. Revoking the session,
revoking the token (RFC 7009), deleting the client, and revoking the user's consent for
that application each mark the family revoked; the next refresh on it fails with
`invalid_grant`.

### Key endpoints

The first five exist under the realm's address, `/realms/{name}/token` and so on. Without that prefix they need the `X-Realm-ID` header, and answer `400` when it is missing. Only `GET /authorize` differs: it sends the browser to a sign-in page.

| Endpoint | Purpose |
|---|---|
| `POST /authorize` | With a JSON body: starts auth code flow (machine path — requires `Authorization: Bearer <token>`); returns a short-lived, single-use code. Token `sub` is used as the user identity. With a form body (`application/x-www-form-urlencoded`): the browser path, the same as `GET /authorize`. |
| `POST /token` | Exchanges code → tokens, or rotates a refresh token |
| `GET  /userinfo` | Returns scope-filtered profile claims for a valid access token |
| `POST /revoke` | Revokes a refresh token and its entire grant family — only for the client the token was issued to |
| `POST /introspect` | Server-side token validation (RFC 7662); use when you can't verify Ed25519 locally. Confidential clients only — a caller without a client secret or `private_key_jwt` assertion gets `401 invalid_client` |
| `GET /realms/{name}/.well-known/jwks.json` | The realm's public keys for local JWT verification. `/jwks`, `/certs` and `/.well-known/jwks.json` without a realm hold the keys of the server itself, never those of a realm |

### JWKS and signing keys

Each realm has its own Ed25519 signing key, stored under the system realm namespace and lazy-loaded on first use. `hearth realm rotate-signing-key` gives a realm a new key. The JWKS endpoint of the realm publishes the current public key, and the old one during the grace period; your services should cache it and refresh on unknown `kid`.

---

## Required actions

**Required actions** are per-user gates on authentication and token issuance. When a user has pending required actions, the OIDC authorization code flow intercepts the login and presents a series of interstitial pages — one per action, in a fixed priority order — before the authorization code is issued. All actions must be completed before the user can obtain tokens.

Five action types are supported: `VERIFY_EMAIL`, `UPDATE_PASSWORD`, `ENROLL_MFA`, `ENROLL_EMAIL_OTP`, and `COMPLETE_PROFILE`. Admins assign and remove actions via `PATCH /admin/realms/{realm_id}/users/{user_id}/required-actions`. Two action types (`ENROLL_MFA` and `ENROLL_EMAIL_OTP`) can also be injected automatically by the engine based on realm policy — for example, when a client requires MFA but the user has no second factor.

→ See [Required actions guide](required-actions.md) for the full admin API, enforcement scope, execution priority, and Keycloak mapping.

---

## Multi-tenancy routing in depth

Each realm is its own OAuth 2.0 and OIDC issuer: `{oidc.issuer}/realms/{name}`. Configure a client library with that issuer, and it finds every endpoint through discovery:

```
https://auth.example.com/realms/acme/.well-known/openid-configuration
https://auth.example.com/.well-known/oauth-authorization-server/realms/acme   (RFC 8414)
https://auth.example.com/.well-known/oauth-protected-resource/realms/acme     (RFC 9728)
```

The same endpoints also exist without the `/realms/{name}` prefix. There a request names its realm with a header:

```
X-Realm-ID: 018e4f2a-3b1c-7d8e-9f0a-1b2c3d4e5f6a
```

The realm is the same on both addresses, and so is the `iss` of the tokens. The server-level document at `/.well-known/openid-configuration` describes the host and does not follow the header, so do not configure a client library with it.

`/.well-known/oauth-protected-resource` names the issuer of `server.default_realm`, or of the only realm when there is one. With several realms and no default, use the realm's own address.

---

## Organizations

**Organizations** are B2B customer groups that live *inside* a realm. They give you per-customer role assignments without creating a separate realm per customer.

```
Realm: "my-saas"
  ├── Organization: "acme-corp"      (org_01...)
  │     ├── member: alice  (role: org.admin)
  │     └── member: bob    (role: org.member)
  └── Organization: "globex"         (org_02...)
        └── member: carol  (role: org.owner)
```

When a user's token is issued in an org context, the `oid` claim is set and org-scoped role assignments contribute to `permissions`. Alice's `billing.write` permission from `org.admin` only applies when `oid` matches `acme-corp` — she cannot access Globex data.

→ See [Organizations guide](organizations.mdx) for invitation flows, membership management, and cascading deletes.

---

## Federation (Social Login / SSO)

Hearth supports external IdP federation — Google, GitHub, Apple, generic OIDC, and SAML — via declarative connectors in `hearth.yaml`.

### YAML owns the connectors

Federation providers follow the same **config-as-code** model as RBAC roles and OAuth applications: `hearth.yaml` is the authoritative source, and Hearth reconciles storage with the YAML state on every startup or `SIGHUP`. As a result:

- **The Admin UI's Identity Providers page is read-only.** It is an inspection surface, not a management surface.
- To **add** a provider: add it to `hearth.yaml`, then reload.
- To **change** a provider: update the YAML entry, then reload.
- To **remove** a provider: delete the YAML entry, then reload. Nobody can sign in with it any more. Existing users keep their account, and the link to the provider works again if the same key returns.

This design keeps secrets (client IDs, client secrets, SAML certificates) in version-controlled config files with access controls, rather than in the database where any admin UI user could view or modify them.

### Account-linking policy

When a federated login arrives with an email that matches an existing local account, Hearth checks the realm's `federation.link_existing_accounts` policy:

| Value | Behavior |
|---|---|
| `confirm` (default) | User must re-authenticate with their local credential before the external identity is linked. Safe default — prevents account takeover via email spoofing. |
| `auto` | External identity is linked immediately on verified-email match. **Account-takeover risk:** an upstream IdP that does not verify email (GitHub, or a generic OIDC IdP that can assert `email_verified: true`) lets an attacker register with a victim's address and sign into the victim's existing Hearth account with its roles and permissions. Use only when the realm federates to exactly one high-trust, email-verifying IdP. |
| `disabled` | Always JIT-provision a new account; never link to an existing one. |

→ See [Federation examples](hearth-yaml-examples/federation.md) for YAML configuration for each provider type.

---

## Further reading

- [Getting Started](getting-started.mdx) — SDK quickstart and PKCE walkthrough
- [RBAC guide](rbac.mdx) — creating roles, assigning permissions, managing groups, SDK helpers
- [Organizations guide](organizations.mdx) — B2B multi-tenancy within a realm
- [Federation examples](hearth-yaml-examples/federation.md) — Google, GitHub, Apple, SAML YAML config
- [Security hardening](security-hardening.md) — production TLS, token TTLs, rate limiting
- [Configuration reference](configuration-reference.md#realmsnamefederation) — full federation field reference
