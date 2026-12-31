## ADDED Requirements

### Requirement: A magic link is redeemed by an application
The token endpoint SHALL authenticate the client of a `urn:hearth:grant-type:magic-link` request like the client of the `authorization_code` grant, before it reads the link. A request without a known client SHALL get `401 invalid_client`. A third-party application and an agent SHALL get `400 unauthorized_client`, because the user saw no consent page. A refusal of the client, and of a scope for a user who already has an account, SHALL NOT use up the link. The tokens SHALL be issued to that client: they carry its `client_id`, the scopes that the request names, the second-factor rule of the application applies, and a DPoP proof binds them. The answer SHALL hold a refresh token only if the application may use the `refresh_token` grant. A link that is used, overtaken or expired, and a missing second factor, SHALL be `400 invalid_grant`. The client does not need to list the grant in its `grant_types`.

#### Scenario: No client is named
- **WHEN** a caller redeems a magic link at `/token` without a `client_id`
- **THEN** the response is `401 invalid_client`
- **AND** the link still works

#### Scenario: The application requires a second factor
- **WHEN** an application with `mfa_required: true` redeems a magic link
- **THEN** it gets `400 invalid_grant` and no token

#### Scenario: The scope names a permission that the user lacks
- **WHEN** an application redeems a magic link with `scope=openid docs.view`, and the user holds other permissions but not `docs.view`
- **THEN** the token and its refreshes carry no permission

#### Scenario: The application proves a key
- **WHEN** the request carries a valid DPoP proof
- **THEN** the access token names the key in `cnf.jkt`, and `token_type` is `DPoP`

### Requirement: A machine token lives as long as the realm says
A token from the `client_credentials` or the `jwt-bearer` grant SHALL live for the access-token lifetime of the realm, and `expires_in` SHALL say so.

#### Scenario: A realm with short tokens
- **WHEN** a realm sets an access-token lifetime of 60 seconds
- **THEN** a `client_credentials` token expires 60 seconds after it was issued
- **AND** `expires_in` is `60`

### Requirement: A refused access token comes with a challenge
A `401` of `/userinfo`, `/v1/me/permissions` and `/oauth/consents` SHALL carry `WWW-Authenticate` (RFC 6750 §3, RFC 9449 §7.1). A request without a token SHALL get `Bearer` without an `error`. A request with a refused token SHALL get `error="invalid_token"`, or the DPoP error with `algs` when the token is bound or was sent with the `DPoP` scheme.

#### Scenario: An expired token
- **WHEN** a client sends an expired access token to `/userinfo`
- **THEN** the response is `401` with `WWW-Authenticate: Bearer` and `error="invalid_token"`

### Requirement: OAuth refusals use the names of the standard
Every refusal of the token, pushed-authorization, revocation, introspection and device-authorization endpoints SHALL be a JSON body with `error` and `error_code`. A body that cannot be read, a missing parameter and an unregistered redirect address SHALL be `invalid_request`. A known grant that the client may not use SHALL be `400 unauthorized_client`; `unsupported_grant_type` is for a grant that Hearth does not know. A token exchange without `subject_token_type` SHALL be `400 invalid_request` (RFC 8693 §2.1).

#### Scenario: A client uses a grant it does not have
- **WHEN** a client without `client_credentials` in its `grant_types` asks for that grant
- **THEN** the response is `400` with `error` `unauthorized_client`

#### Scenario: A body that is not JSON
- **WHEN** a client posts `{` as `application/json` to `/token`
- **THEN** the response is `400` with `error` `invalid_request`

### Requirement: A token shows its own application the claims it grants
The answers of `/userinfo` and `/v1/me/permissions`, refusals too, SHALL carry `Access-Control-Allow-Origin` for an origin that the application of the presented token registered, and for no other origin. `/userinfo` SHALL NOT show a role, group or permission that the presented token does not grant.

#### Scenario: A page of the application
- **WHEN** a page on a registered origin of the application sends its access token to `/userinfo`
- **THEN** the response names that origin in `Access-Control-Allow-Origin`

#### Scenario: A page of another origin
- **WHEN** a page on an unregistered origin sends the same request
- **THEN** the response carries no `Access-Control-Allow-Origin`

### Requirement: Discovery describes the realm
The discovery document SHALL name `registration_endpoint` only when the realm accepts dynamic registration. In this, the document at the root address SHALL follow the default realm, or the only realm of the server. It SHALL state `frontchannel_logout_supported` and `frontchannel_logout_session_supported` as `true`. The protected-resource document SHALL list in `scopes_supported` only scopes that the realm knows.

#### Scenario: Registration is off
- **WHEN** the `dcr_policy` of the realm is `disabled`
- **THEN** its discovery document has no `registration_endpoint`
- **AND** the root document has none either, when this is the default realm or the only one

### Requirement: Introspection names the actor
The introspection answer of a delegated token SHALL carry the `act` claim of that token (RFC 8693 §4.1).

#### Scenario: A resource server introspects an exchanged token
- **WHEN** a resource server introspects a token from a token exchange
- **THEN** the answer carries `act.sub`, the client that performed the exchange

## MODIFIED Requirements

### Requirement: Public metadata answers cross-origin reads
Hearth SHALL send `Access-Control-Allow-Origin: *` on every response of its OIDC discovery, RFC 8414, RFC 9728 and JWKS documents (`/jwks` and `/certs` too), and of `/register`, for the server and for each realm. Hearth SHALL NOT send `Access-Control-Allow-Credentials` on these responses, and SHALL NOT add `Access-Control-Allow-Origin: *` to any other route.

#### Scenario: An SPA on another origin reads the realm JWKS
- **WHEN** a page on `https://app.example.com` sends `GET /realms/acme/.well-known/jwks.json` to Hearth on another origin
- **THEN** the response carries `Access-Control-Allow-Origin: *` and no `Access-Control-Allow-Credentials`

#### Scenario: An SPA on another origin reads discovery
- **WHEN** a page on another origin sends `GET /realms/acme/.well-known/openid-configuration`
- **THEN** the response carries `Access-Control-Allow-Origin: *`

#### Scenario: A browser app registers itself
- **WHEN** a page on `https://app.example.com` registers a client with the redirect address `https://app.example.com/cb`
- **THEN** the page can read the registration, and later the token answers for that client

#### Scenario: A credentialed endpoint stays closed
- **WHEN** a page on an origin that the application of the presented token did not register sends `GET /userinfo` with an `Origin` header
- **THEN** the response carries no `Access-Control-Allow-Origin`

### Requirement: A missing grant parameter is an invalid request
A token request that lacks a parameter its grant needs SHALL be refused with `400` and `error: "invalid_request"`, with the parameter named in `error_description` (RFC 6749 §5.2). A code that was issued with a `code_challenge` and is redeemed without `code_verifier` SHALL be refused with `invalid_grant`, and a request that has every other parameter but names no client with `401 invalid_client`, for each grant that needs a client. A refresh of a token of a public client needs none.

#### Scenario: No refresh token
- **WHEN** a client posts `grant_type=refresh_token` without `refresh_token`
- **THEN** the response is `400` with `error: "invalid_request"`

### Requirement: Revocation is restricted to the caller's own tokens
`/revoke` and its realm twin SHALL revoke a token only when it was issued to the authenticated client (RFC 7009 §2.1). The issuing client SHALL be resolved, in order:

| Token shape | Issuing client |
|-------------|----------------|
| Carries `act` (RFC 8693 exchanged, delegated tokens) | the outermost `act.sub`: the client that performed the exchange |
| Carries `azp` (ID tokens) | `azp` |
| Carries `fid` and no `azp` (access and refresh tokens from the `authorization_code` and `device_code` grants and from the magic-link grant, and every rotation of them) | the grant family's `client_id` |
| Sessionless (`sid = "none"`: `client_credentials`, `jwt-bearer`) | `sub`, the client itself |
| Anything else | none |

Required-action completion, and console, admin and bootstrap logins SHALL record no client on the grant family. Audience membership SHALL NOT confer ownership. A token issued to no client SHALL NOT be revocable through these endpoints by any client. A delegated token (one carrying `act`) SHALL be revoked by its `jti`, leaving the subject's session live. A token issued to another client SHALL be a silent no-op: the response is `200`, identical to the response for an invalid token (RFC 7009 §2.2), and nothing is revoked or audited.

#### Scenario: A client revokes another client's token
- **WHEN** a client posts another client's access token to `/revoke`
- **THEN** the response is `200`
- **AND** the token stays valid and no audit event is written

#### Scenario: A resource server revokes a token naming it in `aud`
- **WHEN** a resource server's client posts a user token whose `aud` names it but which was issued to another client
- **THEN** nothing is revoked

#### Scenario: A delegated token is revoked
- **WHEN** the exchanging client revokes a token it obtained by token exchange
- **THEN** that token stops validating
- **AND** the subject token's session stays live

#### Scenario: A first-party session token is presented
- **WHEN** any client posts a Hearth first-party session token to `/revoke`
- **THEN** nothing is revoked
