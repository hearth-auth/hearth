## ADDED Requirements

### Requirement: Token answers describe the token they carry
Every successful `/token` answer SHALL carry `expires_in` equal to the access token's `exp` minus `iat`, and `scope` equal to the access token's scope; the member SHALL be absent when the token has none. This SHALL hold for every grant type. An access token of a session SHALL expire no later than that session.

#### Scenario: A realm with its own token lifetime
- **WHEN** a realm sets a 300-second access token lifetime and a client refreshes a grant
- **THEN** the answer has `expires_in: 300` and the granted `scope`

### Requirement: A refresh can ask for less scope
A refresh request MAY carry `scope`. The access token SHALL then carry only the requested scopes. The grant is the scope of the sign-in, and the token SHALL carry those requested scopes that the user can have now. A scope outside the grant SHALL be refused with `400 invalid_scope`, and the refresh token SHALL stay usable. The grant itself SHALL keep its scope.

#### Scenario: Less scope
- **WHEN** a client with the scopes `openid profile` refreshes with `scope=openid`
- **THEN** the access token has the scope `openid`
- **AND** the next refresh without `scope` gives `openid profile`

#### Scenario: More scope
- **WHEN** the same client refreshes with `scope=openid phone`
- **THEN** the response is `400 invalid_scope`

#### Scenario: A scope that the user has again
- **WHEN** a user loses and regains the role behind a scope of the sign-in, and the client refreshes with that scope
- **THEN** the access token carries it

### Requirement: Userinfo returns the configured claims unchanged
`/userinfo` SHALL return every claim that the realm's claim profile releases to it, each with its stored type. `email_verified` SHALL be `true` only when the returned `email` is the user's own verified address.

#### Scenario: A value that looks like a number
- **WHEN** a user's display name is `007`
- **THEN** `/userinfo` answers `"name": "007"`

#### Scenario: A mapped e-mail address
- **WHEN** a realm maps `email` to a user attribute with a different address
- **THEN** `/userinfo` answers `"email_verified": false`

### Requirement: A device sign-in matches a browser sign-in
The ID token of a device grant SHALL carry the claims that the realm's claim profile gives an ID token, and the scope that was granted. The ID token SHALL carry `auth_time` of the approving session, and the ID token and the access token SHALL carry the `amr` values of that session. `verification_uri` SHALL be the realm's own page, `/ui/realms/{realm}/device`.

#### Scenario: Approval from a session of another realm
- **WHEN** a browser signed in to another realm opens `verification_uri`
- **THEN** it is sent to the sign-in page of the device's realm

### Requirement: A signed-out browser signs in once
A browser with no session in the realm of an authorization request counts as signed out, also when it has a session in another realm. The endpoint SHALL check the request first, except a plain request without `prompt=none` from a client that is named by the address of a metadata document, which it checks after the sign-in. A `prompt=none` request from such a client that Hearth has not stored yet SHALL get `400`. With `prompt=none` it SHALL redirect to the client with `error=login_required`, for plain, pushed and signed requests. Otherwise it SHALL send the browser to the sign-in page, and one sign-in SHALL satisfy `prompt=login` and `max_age`.

#### Scenario: A silent pushed request
- **WHEN** a signed-out browser presents a pushed request that has `prompt=none`
- **THEN** it is redirected to the client with `error=login_required`

### Requirement: A silent request answers for the user it names
With `prompt=none` and an `id_token_hint` that is not an ID token of the signed-in user, the authorization endpoints SHALL answer `login_required`. `prompt=none` together with another value SHALL be refused with `invalid_request`. A silent request that needs a second factor SHALL be answered with `login_required`, and SHALL leave the browser session as it is.

#### Scenario: Another user
- **WHEN** a client sends `prompt=none` with the ID token of a user who is not the signed-in one
- **THEN** the answer is `login_required`

### Requirement: A request shown in time stays usable during sign-in
A pushed or signed request SHALL be used up when a browser first presents it, and SHALL be refused afterwards and after its expiry (RFC 9126 §4). When the user must sign in first, the browser SHALL finish the same request after the sign-in, however long that takes.

#### Scenario: A slow sign-in
- **WHEN** a browser presents a pushed request in time and the user needs five minutes to sign in
- **THEN** the client receives a code
- **AND** a second use of the same request is refused

### Requirement: Native-app redirect addresses
A client MAY register `http` redirect URIs on `localhost`, `127.0.0.1` and `[::1]`, and private-use scheme URIs with one slash, such as `com.example.app:/callback`. A request SHALL match a registered `127.0.0.1` or `[::1]` URI on any port when the host, path and query are equal. Every other URI SHALL match exactly.

#### Scenario: A port chosen at run time
- **WHEN** a client registered `http://127.0.0.1/cb` and sends `http://127.0.0.1:51004/cb`
- **THEN** the request is accepted

## MODIFIED Requirements

### Requirement: The RSA key signs ID tokens and logout tokens only
The RSA key SHALL sign only the ID tokens and the logout tokens of a client that registered `id_token_signed_response_alg: RS256`, and the signer SHALL refuse any other token. Every path that validates an access, refresh or required-action token (`validate_token`, introspection, `userinfo`, the refresh grant, SDK `verifyToken`) SHALL accept `EdDSA` alone. Hearth SHALL verify `RS256` only where it receives back an ID token it issued: an `id_token_hint` at RP-initiated logout, and an ID token presented to `/revoke`, which ends its session as an `EdDSA` ID token does.

#### Scenario: An RS256 ID token is used as an access token
- **WHEN** an RS256 ID token is presented as a Bearer token to `/userinfo`
- **THEN** it is refused

#### Scenario: An RS256 ID token is revoked
- **WHEN** a client presents its RS256 ID token to `/revoke`
- **THEN** the token's session ends

### Requirement: Tokens are signed with Ed25519 except RS256 ID tokens
Hearth SHALL sign and validate access, refresh and required-action tokens with `EdDSA` (Ed25519) and the realm's own signing key. The single exception is the ID token and the logout token of a client that registered `id_token_signed_response_alg: RS256`, which Hearth SHALL sign with `RS256` (OIDC Core §15.1, Back-Channel Logout §2.4). For every other client both are signed with `EdDSA`. Hearth SHALL never issue or advertise `HS256` or `alg:none`. Discovery SHALL advertise `id_token_signing_alg_values_supported: ["RS256", "EdDSA"]` on both the global document and the realm-scoped document.

#### Scenario: An unsigned token is presented
- **WHEN** a token with `alg=none` is presented for validation
- **THEN** it is refused, whatever its claims say

#### Scenario: HMAC key confusion
- **WHEN** a token signed with HMAC, using a public key as the secret, is presented
- **THEN** it is refused

#### Scenario: Discovery lists both ID token algorithms
- **WHEN** a client fetches `/.well-known/openid-configuration` or `/realms/{realm}/.well-known/openid-configuration`
- **THEN** `id_token_signing_alg_values_supported` is `["RS256", "EdDSA"]`

## RENAMED Requirements

- FROM: `### Requirement: The RSA key signs ID tokens only`
- TO: `### Requirement: The RSA key signs ID tokens and logout tokens only`
