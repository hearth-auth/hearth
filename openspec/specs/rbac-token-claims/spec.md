# rbac-token-claims Specification

## Purpose
The authorization claims in issued tokens: the claim schema, scope narrowing, permission-delivery modes, and the permissions of delegated (`act`) tokens.
## Requirements
### Requirement: Access tokens carry identity and RBAC claims
An access token SHALL carry the claims `sub`, `iss`, `aud`, `exp`, `iat`, `sid`, `tid`, `token_type`, `jti` and `scope`, and, in `embedded` mode, `roles`, `groups` and `permissions`. Refresh tokens carry them where applicable. `tid` (the realm ID) SHALL always be present; every permission check is implicitly bound to it. `oid` (the organization ID) SHALL be present only when the token was issued in an organization context; its presence MAY enable organization-scoped role assignments. `roles` and `groups` SHALL carry names (role names and group slugs), not IDs; they are informational. `permissions` SHALL carry the resolved flat set, and it is the authoritative claim: client-side permission checks read exclusively from it. A `client_credentials` token has no user: it SHALL carry no `roles`, `groups` or `permissions`.

#### Scenario: A client-credentials token
- **WHEN** a machine client obtains a token with the `client_credentials` grant
- **THEN** the token carries no `roles`, `groups` or `permissions` claim

#### Scenario: A typical user token
- **WHEN** `alice` in realm `acme`, organization `acme-corp`, holds `docs.admin` (with parent `docs.editor`) through the groups `leads` and `engineers`, and obtains a token with `scope=openid profile docs`
- **THEN** the token carries `tid`, `oid`, `token_type: access`, `sid`, `jti`, `scope: "openid profile docs"`, `roles: ["docs.admin"]`, `groups: ["leads", "engineers"]` and `permissions: ["docs.view", "docs.edit", "docs.delete"]`

#### Scenario: A token issued outside an organization
- **WHEN** a token is issued with no organization context
- **THEN** it carries no `oid` claim

### Requirement: RBAC-bearing tokens are Ed25519-signed and realm-bound
Tokens MUST be signed with Ed25519, in every permission-delivery mode. A verifier MUST reject `alg: none` and symmetric algorithms. A token MUST carry the `iss`, `aud` and `tid` of the target realm. A verifier MUST NOT accept a token from another realm.

#### Scenario: An unsigned token
- **WHEN** a token with `alg: none` is presented
- **THEN** it is rejected

#### Scenario: A token from another realm
- **WHEN** a token whose `tid` names realm A is presented to realm B
- **THEN** it is rejected

### Requirement: An oversize claim set fails issuance
When the resolved claim set exceeds any token-size bound, token issuance SHALL fail with HTTP `413 Payload Too Large` and the body `{"error": "token too large", "error_code": "HEARTH_TOKEN_TOO_LARGE"}`. The access-token, ID-token and userinfo payloads SHALL each be checked against the same bounds. The internal error SHALL name the bound with its target as a prefix (`access_token_`, `id_token_` or `userinfo_`), followed by `permissions_per_token`, `roles_per_token`, `groups_per_token` or `claims_bytes_per_token`, with the limit and the actual value. Clients handle the error by requesting a narrower scope. Operators who see it persistently should audit the user's role assignments for over-broad roles.

#### Scenario: A user resolves to 127 permissions
- **WHEN** a token is requested for a user whose resolved set holds 127 permissions
- **THEN** the response is `413` with `error` `token too large` and `error_code` `HEARTH_TOKEN_TOO_LARGE`
- **AND** no token is issued

### Requirement: Issuance resolves RBAC before it signs
For every grant that issues a user token, the identity layer SHALL resolve the user's permissions through the RBAC engine (realm, user, session, organization and requested scope), then check the result against the token-size bounds, then build the claims, then sign the token. A token SHALL NOT be signed before its claim set passed the size check.

#### Scenario: Authenticate, assign, issue
- **WHEN** a user authenticates, an admin assigns the user a role, and the user obtains a token
- **THEN** the token's `permissions` claim grants the role's permissions

### Requirement: The granted scope narrows embedded permissions
`POST /token` SHALL accept the standard OAuth 2.0 `scope` parameter and pass it to resolution as the requested scope. Every permission-bearing scope of the grant SHALL narrow: the effective set is intersected with the union of what the granted scopes admit. A raw permission scope (`docs.view`) admits that permission. A scope of the token's audience (the realm's scopes, or those of the protected resource when a `resource` is named) admits its permission list, and is granted only when the user holds all of it (see `custom-permissions`). OIDC standard scopes admit nothing and narrow nothing. A scope that the audience does not know SHALL be refused with `invalid_scope`. A tool deny (`tool.{name}.deny`, `toolgroup.{name}.deny`) that the user holds is a restriction, not a grant: narrowing SHALL keep it. For a first-party client, a grant whose request named no permission-bearing scope SHALL NOT be narrowed: the full resolved set is embedded. When the request named one and none was granted, the token SHALL hold no permissions except tool denies, also after the code exchange and after each refresh. A third-party client MUST request a scope, and a grant with no permission-bearing scope SHALL give it no permissions. An extra scope never buys more authority: `openid docs:read` resolves exactly as `docs:read`. The authorization-code exchange, every refresh rotation and the device grant SHALL apply this rule to an `embedded` token's `permissions`. The refresh token SHALL carry the grant's `scope`, so a token narrowed to a bundle stays narrowed after refresh.

#### Scenario: A scope narrows the token
- **WHEN** a user holds `docs.view`, `docs.edit` and `hearth.admin`, the realm registers the scope `docs:edit` with `docs.view` and `docs.edit`, and a token is requested with `scope=docs:edit`
- **THEN** the token's `permissions` are `["docs.view", "docs.edit"]`

#### Scenario: An OIDC scope does not widen a narrowed token
- **WHEN** a token is granted `openid docs:read`
- **THEN** its permissions equal those of a token granted `docs:read`

#### Scenario: Refresh keeps the narrowing
- **WHEN** a token narrowed to a bundle is refreshed
- **THEN** the new access token carries the same narrowed permissions

#### Scenario: Narrowing keeps a tool deny
- **WHEN** a user holds `tool.send_email.invoke` and `tool.send_email.deny`, and a token is requested with `scope=tool.send_email.invoke`
- **THEN** the token's `permissions` hold `tool.send_email.deny` and not `tool.send_email.invoke`
- **AND** the tool check denies `send_email`

#### Scenario: A deny granted after sign-in
- **WHEN** an admin gives a user `tool.send_email.deny` after a narrowed grant was made, and the grant is refreshed
- **THEN** the new access token carries the deny

### Requirement: Every OAuth client has an access-token authorization mode
Every OAuth client SHALL carry an `access_token_authorization` field that decides which RBAC claims the issued token embeds and how resource servers obtain RBAC data:

| Mode | Enum value | RBAC claims in the JWT | Live RBAC call |
|------|------------|------------------------|----------------|
| `embedded` | `EMBEDDED` (default) | `roles`, `groups`, `permissions` | none |
| `introspection` | `INTROSPECTION` | none | `POST /realms/{realm}/introspect` |
| `decision` | `DECISION` | none | `POST /oauth/authorize` |

`embedded` MUST be the mode of every client whose `access_token_authorization` is omitted. An admin SHALL set the mode of a client registered at runtime through the admin API, at registration (`POST /admin/applications`) or later (`PATCH /admin/applications/{id}`).

An operator SHALL set the mode of an application declared in `hearth.yaml` with the application's `access_token_authorization` key: `embedded`, `introspection` or `decision`. `hearth.yaml` SHALL own that mode. Every reconcile SHALL apply the declared mode, except for an application that Hearth leaves unchanged because the file takes its last credential away (see `rbac-admin-api`), and SHALL apply `embedded` when the key is omitted. Config load SHALL refuse any other value. The admin API SHALL refuse a request that changes the mode of a `hearth.yaml`-declared application with `409`, and SHALL leave the client unchanged. A request that names the mode the client already has SHALL NOT be refused for that field.

#### Scenario: A client registered without the field
- **WHEN** an admin registers a client and omits `access_token_authorization`
- **THEN** the client's mode is `embedded`

#### Scenario: A client switched to introspection
- **WHEN** an admin sends `PATCH /admin/applications/{id}` with `{ "access_token_authorization": "introspection" }`
- **THEN** later tokens for that client carry no `roles`, `groups` or `permissions` claims

#### Scenario: A resource server declared in hearth.yaml
- **WHEN** `hearth.yaml` declares an application with `access_token_authorization: introspection`
- **THEN** after reconcile the client's mode is `introspection`
- **AND** the client can introspect a user-session token with no `azp` that another client of the realm obtained

#### Scenario: The key is removed from hearth.yaml
- **WHEN** the operator removes `access_token_authorization` from a YAML-declared application and Hearth reconciles again
- **THEN** the client's mode is `embedded`

#### Scenario: An admin changes the mode of a hearth.yaml application
- **WHEN** an admin sends `PATCH /admin/applications/{id}` with a mode that differs from the mode `hearth.yaml` declares for that application
- **THEN** the response is `409`, the message names `hearth.yaml`, and the client's mode does not change

### Requirement: Embedded mode resolves RBAC into the token
In `embedded` mode Hearth SHALL resolve RBAC at token issuance and embed the claim set in the JWT. Resource servers verify the signature locally and read claims from the token, with no network call at authorization time. Permission changes SHALL take effect at the next token refresh, bounded by `access_token_ttl`. The token-size bounds apply, and issuance SHALL fail when the resolved set exceeds them. Validating an `embedded` token SHALL need zero heap allocations, no syscalls and no network calls.

#### Scenario: A resource server authorizes an embedded token
- **WHEN** a resource server receives an `embedded` token that carries `docs.edit`
- **THEN** it verifies the Ed25519 signature with the realm's JWKS and authorizes from the `permissions` claim, with no call to Hearth

### Requirement: Introspection and decision tokens carry no RBAC claims
When a client is in `introspection` or `decision` mode, the issued JWT SHALL carry only identity claims (`sub`, `tid`, `sid`, `iss`, `exp`, `iat`, `jti`, `scope`). The `roles`, `groups` and `permissions` claims SHALL be omitted.

#### Scenario: A decision-mode client's token
- **WHEN** a user obtains a token through a client in `decision` mode
- **THEN** the token has no `roles`, `groups` or `permissions` claim

### Requirement: Introspection returns live RBAC to introspection-mode clients
`POST /realms/{realm_id}/introspect` SHALL accept the token in the `token` parameter, with an optional `token_type_hint`, and SHALL authenticate the client by HTTP Basic (`client_id:client_secret`) or by body fields. Hearth SHALL validate the token's signature, expiry and session liveness, then resolve RBAC live at introspection time. Hearth SHALL add `roles`, `groups`, `permissions` and `mode` to the RFC 7662 response only when the introspecting client itself has `access_token_authorization: introspection` or `decision`. An introspecting client in `embedded` mode SHALL receive a standard RFC 7662 response without those fields. An inactive token SHALL produce `{ "active": false }` with every other field omitted (RFC 7662 §2.2). The live `roles`, `groups` and `permissions` are the token's authority, not the user's.

#### Scenario: An introspection-mode resource server introspects an active token
- **WHEN** an `introspection`-mode client posts an active access token
- **THEN** the response holds `active: true`, `sub`, `client_id`, `scope`, `exp`, `iss`, `mode: "introspection"`, and the live `permissions`, `roles` and `groups`

#### Scenario: An embedded-mode client introspects
- **WHEN** an `embedded`-mode client introspects an active token
- **THEN** the response is a standard RFC 7662 response with no `permissions`, `roles` or `groups`

#### Scenario: An inactive token
- **WHEN** an expired or revoked token is introspected
- **THEN** the response is `{ "active": false }` and carries no other field

### Requirement: Introspection is restricted to the token's audience
A client SHALL introspect only a token explicitly bound to it (RFC 7662 §2). A member of the token's `aud` is named by its issued `client_id`. A client that introspects as the resource server of a protected resource named in the token's `aud` SHALL count as an `aud` member under every rule below.

- A token that carries an `azp` claim SHALL be introspectable only by the `azp` client or by a member of the token's `aud`.
- A token with no `azp` and `sid == "none"` (a `client_credentials` token) SHALL be introspectable only by the issuing client (`sub == client_id`) or by an explicit `aud` member.
- A user-session token with no `azp` SHALL be introspectable only by an `aud` member, by an active client in `introspection` or `decision` mode, by the client that an RFC 8693 exchanged token's outermost `act.sub` names, or by the client the token's grant family was issued to.

Every other case SHALL return `{ "active": false }`.

#### Scenario: Resource server A introspects a token for resource server B
- **WHEN** client A introspects a `client_credentials` token issued to client B whose `aud` does not name A
- **THEN** the response is `{ "active": false }`

#### Scenario: A bound token introspected by its authorized party
- **WHEN** the client named in a token's `azp` introspects that token
- **THEN** the token is reported according to its state

#### Scenario: An unrelated embedded-mode client introspects a user token
- **WHEN** an `embedded`-mode client that is not in the token's `aud` and did not receive the token's grant introspects a user-session token with no `azp`
- **THEN** the response is `{ "active": false }`

#### Scenario: The client that received the grant introspects its user token
- **WHEN** the client a user-session token's grant family was issued to introspects that token
- **THEN** the token is reported according to its state

### Requirement: The decision endpoint answers one permission per call
In `decision` mode, resource servers MUST call `POST /oauth/authorize` once per protected request. The request SHALL carry `Authorization: Bearer <access_token>` (for a DPoP-bound token `Authorization: DPoP <access_token>` and a proof), `X-Realm-ID: <realm_uuid>`, `Content-Type: application/json`, and a JSON body with `permission` (required), `organization_id` (optional) and `resource` (optional, an RFC 8707 resource URI). The organization context SHALL be the token's own `oid`; without `oid`, only realm scope applies. `organization_id` MAY restate the token's `oid`; naming any other organization, or naming any organization for a token minted without `oid`, SHALL answer `{"allowed": false}`. When `resource` is present it MUST be named by the token's `aud`, compared in canonical form; otherwise the answer SHALL be `{"allowed": false}`. The token MUST pass every check that token validation applies, and the decision SHALL be taken against the token's live authority. For a `tool.<name>.invoke` permission, the answer SHALL follow the same rule as `/v1/tools/invoke`: a permission through a tool group counts, and a deny of the tool or of its group wins. Client-credential tokens have no user and SHALL always be denied. Every valid request SHALL get HTTP `200` with `{ "allowed": true }` or `{ "allowed": false }`. A request with no `permission` field SHALL get HTTP `400`.

#### Scenario: A held permission
- **WHEN** a valid user token whose live authority includes `docs.edit` asks for `docs.edit`
- **THEN** the response is `200` with `{ "allowed": true }`

#### Scenario: Another organization
- **WHEN** a token minted in organization A asks with `organization_id` naming organization B
- **THEN** the response is `200` with `{ "allowed": false }`

#### Scenario: A resource outside the audience
- **WHEN** a token minted for resource server A asks with a `resource` that its `aud` does not name
- **THEN** the response is `200` with `{ "allowed": false }`

#### Scenario: The permission field is missing
- **WHEN** the body has no `permission`
- **THEN** the response is `400`

#### Scenario: A tool held through a group
- **WHEN** the user holds `toolgroup.mail.invoke`, the group `mail` contains `read_mail`, and the token asks for `tool.read_mail.invoke`
- **THEN** the response is `200` with `{ "allowed": true }`

#### Scenario: A denied tool
- **WHEN** the user holds `tool.read_mail.invoke` and `tool.read_mail.deny`, and the token asks for `tool.read_mail.invoke`
- **THEN** the response is `200` with `{ "allowed": false }`

### Requirement: The decision endpoint fails closed
Hearth MUST answer `{"allowed": false}`, never `{"allowed": true}`, when the signature is invalid, the token is expired, the session is revoked, the token is on the JTI blocklist, the token's `aud` names a removed protected resource, the token's `cnf.jkt` is blocked, `resource` is not in the token's `aud`, or the requested permission is not in the token's live authority. An internal resolution error SHALL also answer `200` with `{"allowed": false}`. The answer SHALL NOT distinguish between an invalid token, an expired session, a missing permission and an internal error.

#### Scenario: A revoked session
- **WHEN** a token whose session was revoked asks for a permission the user holds
- **THEN** the response is `200` with `{ "allowed": false }`

#### Scenario: A blocked DPoP key
- **WHEN** a token whose `cnf.jkt` is blocked asks for any permission
- **THEN** the response is `200` with `{ "allowed": false }`

### Requirement: The decision endpoint is an internal service endpoint
`POST /oauth/authorize` MUST be treated as an internal service endpoint. Operators MUST NOT expose it to the public internet or to browser clients. Resource servers SHOULD implement a circuit breaker or a timeout, so a Hearth slowdown cannot stall every protected request. On an HTTP `5xx`, resource servers SHOULD deny the request and SHOULD NOT retry in the hot path. On an HTTP `400`, resource servers deny the request and treat it as a client programming error.

#### Scenario: Hearth returns a server error
- **WHEN** a resource server receives `503` from `POST /oauth/authorize`
- **THEN** it denies the protected request without retrying in the request path

### Requirement: Live resolution answers for the token
Introspection, decision and `GET /v1/me/permissions` SHALL resolve RBAC live, and SHALL answer for the token, never for the user behind it. The live authority SHALL be what an `embedded` token issued to the same client for the same grant would carry, resolved at the time of the call:

1. The claim profile of the client the token was issued to applies. That client is named by the RFC 9068 `client_id` claim; a token without one is a Hearth first-party session token. Under the default claim profile, a third-party client's token SHALL resolve to no roles and no groups unless the realm releases them to that client, and to no permissions other than the tool permissions that the user agreed to (see `custom-permissions`). A `client_id` that names an unknown client SHALL resolve to nothing.
2. Every permission-bearing scope of the token SHALL narrow, by the same rule that issuance applies.
3. A token that carries `act` (RFC 8693) SHALL be capped at the `permissions` it carries, and SHALL carry no roles or groups.

A client-credentials token has no user and SHALL resolve to nothing. Introspection, decision and `GET /v1/me/permissions` SHALL use the token's own `oid` as the organization context, while the organization is active and the user is a member of it. Removing a member SHALL delete the roles and permissions that the user holds in that organization. Assigning a role or granting a permission in an organization to a user who is not a member of it SHALL be refused with `400` (an extra organization role: `409` with `not_a_member`).

#### Scenario: A third-party client's token is introspected
- **WHEN** a token issued to a third-party client under the default claim profile, with no scope that names a tool, is introspected by an `introspection`-mode client
- **THEN** `roles`, `groups` and `permissions` are empty
- **AND** `POST /oauth/authorize` with that token answers `{ "allowed": false }`

#### Scenario: A delegated token is checked live
- **WHEN** a delegated token carrying `permissions: ["docs.view"]` asks the decision endpoint for `docs.edit`, which the subject user holds
- **THEN** the answer is `{ "allowed": false }`

#### Scenario: A member is removed from the organization
- **WHEN** a user is removed from an organization and presents a token that names it
- **THEN** introspection, decision and `GET /v1/me/permissions` answer without the authority held in the organization

#### Scenario: A removed member comes back
- **WHEN** a user who held a role in an organization is removed and added again
- **THEN** the user holds only what the new membership gives

#### Scenario: A role or permission in an organization for a user who is not a member
- **WHEN** an administrator assigns a role, or grants a permission, in an organization to a user who is not a member of it
- **THEN** the answer is `400` and nothing is stored

### Requirement: Resource-server obligations per mode
A resource server MUST follow the contract of the client's mode:

- All modes: verify the Ed25519 signature and the `iss`, `aud` and `tid` of the target realm.
- `embedded`: verify `exp`, `iat` and the signature on every request; accept that RBAC claims reflect the user's state at issuance and are stale after a role or group change until the next issuance; refresh the JWKS when signature verification fails.
- `introspection`: forward the bearer token in the `token` parameter; authenticate with `client_id` and `client_secret` by HTTP Basic on every call; treat `active: false` or any network error as a denial, and inspect no other field of an inactive response; authorize from the `permissions` field of the response. Introspection responses SHOULD NOT be cached, since caching defeats the freshness guarantee.
- `decision`: treat `allowed: false` as a denial whatever its cause; MUST NOT cache a decision across requests.

#### Scenario: An introspection call fails on the network
- **WHEN** an `introspection`-mode resource server cannot reach Hearth
- **THEN** it denies the request

#### Scenario: A signature does not verify
- **WHEN** an `embedded`-mode resource server fails to verify a token signature
- **THEN** it refreshes the realm's JWKS before it decides

### Requirement: Revocation propagation depends on the mode
Revoking a refresh token or a session SHALL NOT immediately invalidate access tokens already issued in `embedded` mode: their permissions persist until `access_token_ttl` expires (default 15 minutes). In `introspection` and `decision` modes, a revocation SHALL be reflected by the next `/introspect` or `/oauth/authorize` call, which re-checks session liveness. Operators who need tighter bounds in `embedded` mode configure a shorter `access_token_ttl`.

#### Scenario: A session is revoked under each mode
- **WHEN** a user's session is revoked while an access token is outstanding
- **THEN** an `embedded` resource server keeps accepting the token until it expires
- **AND** the next introspection or decision call for that token denies it

### Requirement: The organization context comes from the authorization request
`/authorize` SHALL accept an optional `organization` parameter that holds an organization ID or slug of the realm, on every authorization surface: the browser query, JAR, PAR, and `/authorize` over JSON through a pushed `request_uri`. The server SHALL accept it only when the organization is `Active` and the signed-in user holds an active membership in it. Any other case SHALL be refused with one error, `access_denied`, with one fixed `error_description`, so the response does not tell an unknown organization from a missing membership. The authorization code SHALL store the organization ID, and the access token, the refresh token and the ID token SHALL carry it as `oid`. Permission resolution for the token SHALL use that organization. A `refresh_token` grant SHALL keep `oid`, SHALL resolve permissions in that organization, and SHALL fail with `invalid_grant` when the organization is no longer `Active` or the user is no longer a member. Without the parameter, the flow SHALL stay in realm context and the token SHALL carry no `oid`.

#### Scenario: A member signs in to an organization
- **WHEN** a user with an active membership in organization `acme` completes an authorization-code flow with `organization=acme`
- **THEN** the access token and the ID token carry `oid` equal to `acme`'s ID, and the access token carries the user's `acme`-scoped role permissions

#### Scenario: A non-member names an organization
- **WHEN** a user who is not a member of `acme` sends `organization=acme`, and another request names an organization that does not exist
- **THEN** both are refused with `access_denied` and the same `error_description`

#### Scenario: Membership ends before a refresh
- **WHEN** a refresh family was issued with `oid` for `acme`, and the user's membership in `acme` is removed
- **THEN** the next refresh fails with `invalid_grant`

### Requirement: Entity IDs are bare UUIDs
Every entity ID that Hearth issues SHALL be the bare, lowercase, hyphenated UUID: in token claims (`sid`, `tid`, `oid`), in API and SCIM responses, in webhook payloads, in audit records, in logout tokens and in backup manifests. A token's `sub` SHALL name its subject in one of three forms:

| Subject | `sub` |
|---|---|
| A user | the user's bare UUID, equal to the user's `id` in the admin API and SCIM |
| An OAuth client, also the login of an agent (a sessionless `client_credentials` or JWT-bearer token) | `client_<uuid>` |
| An agent, in an AAT, a capability token or a transaction token | `agt_<uuid>` |

A `sub` with the `client_` or `agt_` prefix SHALL NOT be read as a user. When Hearth parses an ID or a claim, it SHALL also accept the prefixed forms earlier releases issued (`user_`, `session_`, `realm_`, `org_` and the others), so a token issued before an upgrade stays valid until it expires.

#### Scenario: A user's token subject is their API id
- **WHEN** a client creates a user through SCIM, and the user then signs in through that client
- **THEN** the access token's `sub` equals the SCIM `id`
- **AND** its `sid` and `tid` are bare UUIDs

#### Scenario: A client token keeps its subject namespace
- **WHEN** a client obtains a token with the `client_credentials` grant
- **THEN** the token's `sub` is `client_<uuid>`, and Hearth does not read it as a user

#### Scenario: A token issued before the upgrade
- **WHEN** a request presents an unexpired access token whose `sub` is `user_<uuid>` and whose `sid` is `session_<uuid>`
- **THEN** Hearth accepts it as it accepts a token with bare IDs

### Requirement: A code over JSON keeps the organization of its token
`/authorize` over JSON SHALL issue a code in the organization context of the Bearer token, and SHALL refuse a pushed request that names another organization with `403` and `access_denied`. The JSON body itself has no member for an organization or a resource. A user changes the organization in the browser flow.

#### Scenario: A realm token names an organization
- **WHEN** a token without `oid` asks `/authorize` over JSON with a pushed request that names `organization=acme`
- **THEN** the response is `access_denied`

#### Scenario: An organization token names none
- **WHEN** a token with `oid` for `acme` asks for a code and names no organization
- **THEN** the tokens from that code carry `oid` for `acme`

### Requirement: A delegated token carries only the user's tool permissions
When Hearth issues a delegated token by RFC 8693 token exchange (`urn:ietf:params:oauth:grant-type:token-exchange`), the token's `permissions` SHALL be the `tool.*` and `toolgroup.*` permissions that all of these allow: the subject token, the user's permissions at that moment, and the scopes of the delegated token, resolved at its target. A scope that names no permission SHALL give none. Every other permission, `hearth.*` included, SHALL be left out. A tool deny of the user SHALL stay in the token, and SHALL remove the permission that it denies. The actor's own permissions SHALL add nothing. The delegated token's `roles` and `groups` SHALL be empty.

#### Scenario: An agent exchanges an admin's token
- **WHEN** user Alice holds `{hearth.admin, docs.delete, tool.mail.invoke}`, and agent Foo exchanges Alice's access token with a scope that names all three
- **THEN** the delegated token carries `sub: alice` and `act: {sub: foo}`
- **AND** its `permissions` are `tool.mail.invoke`

#### Scenario: The scope names no permission
- **WHEN** a client exchanges Alice's access token, and the scope of the delegated token is `openid`
- **THEN** its `permissions` are empty

#### Scenario: The user lost a permission
- **WHEN** Alice loses `tool.mail.invoke` after her token was issued, and a client then exchanges the token
- **THEN** the delegated token does not hold `tool.mail.invoke`

#### Scenario: The user has a deny
- **WHEN** Alice holds `tool.mail.deny`
- **THEN** the delegated token holds `tool.mail.deny` and not `tool.mail.invoke`

#### Scenario: An exchange without an actor token
- **WHEN** a client exchanges Alice's access token and sends no `actor_token`
- **THEN** the delegated token carries `act` naming that client
- **AND** its `permissions` follow the same rule as with an `actor_token`

### Requirement: The token header names the kind of token
The JOSE header of every access token Hearth issues SHALL carry `typ` `at+jwt` (RFC 9068 §2.1), for every grant, token exchange included. A refresh token's header SHALL carry `rt+jwt`, an ID token's `JWT`, and a capability token's `cap+jwt`. An API that verifies tokens locally SHOULD accept only `at+jwt` (RFC 9068 §4), so a refresh token never works as an access token. Hearth SHALL refuse a token whose header `typ` is not the one for its `token_type` claim.

#### Scenario: A code exchange
- **WHEN** a client exchanges an authorization code with the scope `openid`
- **THEN** the access token's header carries `typ` `at+jwt`, the refresh token's `rt+jwt` and the ID token's `JWT`

#### Scenario: A client-credentials token
- **WHEN** a machine client obtains a token with the `client_credentials` grant
- **THEN** its header carries `typ` `at+jwt`

#### Scenario: The header contradicts the claim
- **WHEN** a token signed by the realm's key carries `typ` `at+jwt` and `token_type` `refresh`
- **THEN** Hearth refuses it

#### Scenario: An access token without a kind
- **WHEN** a token signed by the realm's key carries `typ` `JWT` and `token_type` `access`
- **THEN** Hearth refuses it

#### Scenario: Another kind of token as a bearer token
- **WHEN** a refresh token or an ID token is sent as the bearer token of any endpoint
- **THEN** Hearth refuses it

### Requirement: A scope that names an unknown permission is refused
In a request for a user, a scope in the form of a permission SHALL be `invalid_scope` when the user does not hold it, no role of the realm grants it, no user of the realm holds it directly, and the realm did not register it. The device-authorization endpoint SHALL refuse such a scope before it gives out a code. A permission that the realm knows and the user does not hold is left out of the token of a first-party application without an error, when another scope of the request can be granted. When none can be granted, the request SHALL be `invalid_scope`. For a third-party application, a permission that the user does not hold SHALL make the request `invalid_scope`. A permission in Hearth's own reserved namespace counts as known. A refresh SHALL leave out a permission that the realm no longer knows.

#### Scenario: A misspelled permission
- **WHEN** an application asks for `docs.veiw` and the realm knows only `docs.view`
- **THEN** the answer is `invalid_scope`

#### Scenario: A misspelled permission in a device request
- **WHEN** a device asks for `docs.veiw` at the device-authorization endpoint and the realm does not know it
- **THEN** the answer is `400 invalid_scope` and no code exists

#### Scenario: A permission that somebody else holds directly
- **WHEN** a first-party application asks for `openid beta.access`, and no role grants `beta.access` and one other user holds it directly
- **THEN** the token is issued without it

#### Scenario: A permission that the user lacks
- **WHEN** a first-party application asks for `openid docs.view`, a role of the realm grants `docs.view`, and the user lacks it
- **THEN** the token is issued without it

