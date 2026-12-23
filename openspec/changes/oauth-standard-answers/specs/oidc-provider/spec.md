## ADDED Requirements

### Requirement: Token answers describe the token they carry
Every successful `/token` answer SHALL carry `expires_in` equal to the access token's `exp` minus `iat`, and `scope` equal to the access token's scope (an empty string when it has none). This SHALL hold for every grant type.

#### Scenario: A realm with its own token lifetime
- **WHEN** a realm sets a 300-second access token lifetime and a client refreshes a grant
- **THEN** the answer has `expires_in: 300` and the granted `scope`

### Requirement: A refresh can ask for less scope
A refresh request MAY carry `scope`. The access token SHALL then carry only the requested scopes. A scope outside the grant SHALL be refused with `400 invalid_scope`, and the refresh token SHALL stay usable. The grant itself SHALL keep its scope.

#### Scenario: Less scope
- **WHEN** a client with the scopes `openid profile` refreshes with `scope=openid`
- **THEN** the access token has the scope `openid`
- **AND** the next refresh without `scope` gives `openid profile`

#### Scenario: More scope
- **WHEN** the same client refreshes with `scope=openid phone`
- **THEN** the response is `400 invalid_scope`

### Requirement: Userinfo returns the configured claims unchanged
`/userinfo` SHALL return every claim that the realm's claim profile releases to it, each with its stored type. `email_verified` SHALL be `true` only when the returned `email` is the user's own verified address.

#### Scenario: A value that looks like a number
- **WHEN** a user's display name is `007`
- **THEN** `/userinfo` answers `"name": "007"`

#### Scenario: A mapped e-mail address
- **WHEN** a realm maps `email` to a user attribute with a different address
- **THEN** `/userinfo` answers `"email_verified": false`

### Requirement: A device sign-in matches a browser sign-in
The ID token of a device grant SHALL carry the claims that the realm's claim profile gives an ID token, and the scope that was granted. When the approving session proved a second factor, the ID token and the access token SHALL carry `amr`. `verification_uri` SHALL be the realm's own page, `/ui/realms/{realm}/device`.

#### Scenario: Approval from a session of another realm
- **WHEN** a browser signed in to another realm opens `verification_uri`
- **THEN** it is sent to the sign-in page of the device's realm

### Requirement: A signed-out browser signs in once
A browser with no session in the realm of an authorization request counts as signed out, also when it has a session in another realm. The endpoint SHALL check the request first. With `prompt=none` it SHALL redirect to the client with `error=login_required`, for plain, pushed and signed requests. Otherwise it SHALL send the browser to the sign-in page, and one sign-in SHALL satisfy `prompt=login` and `max_age`.

#### Scenario: A silent pushed request
- **WHEN** a signed-out browser presents a pushed request that has `prompt=none`
- **THEN** it is redirected to the client with `error=login_required`

### Requirement: A request shown in time stays usable during sign-in
The expiry of a pushed or signed request SHALL be judged at the time the browser first presented it, when it comes back from the sign-in page within 10 minutes. The request SHALL still be used only once.

#### Scenario: A slow sign-in
- **WHEN** a browser presents a pushed request in time and the user needs five minutes to sign in
- **THEN** the client receives a code
- **AND** a second use of the same request is refused

### Requirement: Native-app redirect addresses
A client MAY register `http` redirect URIs on `localhost`, `127.0.0.1` and `[::1]`, and private-use scheme URIs with one slash, such as `com.example.app:/callback`. A request SHALL match a registered `127.0.0.1` or `[::1]` URI on any port when the host, path and query are equal. Every other URI SHALL match exactly.

#### Scenario: A port chosen at run time
- **WHEN** a client registered `http://127.0.0.1/cb` and sends `http://127.0.0.1:51004/cb`
- **THEN** the request is accepted
