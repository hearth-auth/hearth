## ADDED Requirements

### Requirement: The Authorization scheme matches the token
An access token with `cnf.jkt` MUST be sent as `Authorization: DPoP <token>` (RFC 9449 §7.1), and an
access token without it as `Authorization: Bearer <token>`. Hearth SHALL refuse any other pairing with
`401 invalid_token`, at the admin and SCIM routes too. `POST /oauth/authorize` SHALL answer
`{"allowed": false}` instead, and dynamic registration `401` with `error: "unauthorized"`. The scheme name SHALL be compared without regard
to case.

#### Scenario: A bound token with the DPoP scheme
- **WHEN** a client sends `Authorization: DPoP <bound token>` with a valid proof to `GET /userinfo`
- **THEN** the request is served

#### Scenario: A bound token with the Bearer scheme
- **WHEN** a client sends `Authorization: Bearer <bound token>` with a valid proof to `GET /userinfo`
- **THEN** the response is `401 invalid_token`

#### Scenario: An unbound token with the DPoP scheme
- **WHEN** a client sends `Authorization: DPoP <unbound token>` to `GET /userinfo`
- **THEN** the response is `401 invalid_token`

### Requirement: A token that cannot be checked does not skip the proof
An admin or SCIM request MUST be refused before the handler runs when the validation of its access token
fails for any reason and the token names a `cnf.jkt`.

#### Scenario: Storage does not answer during the check
- **WHEN** a bound token reaches `GET /admin/users` without a proof while storage refuses the read
- **THEN** the request is not served

### Requirement: Token exchange honours dpop_bound_access_tokens
A token exchange by a client with `dpop_bound_access_tokens: true` MUST carry a valid `DPoP` proof,
whether or not the subject token is bound. Without one it SHALL be refused with
`400 invalid_dpop_proof`.

#### Scenario: No proof
- **WHEN** a client with `dpop_bound_access_tokens: true` exchanges an unbound token without a proof
- **THEN** the response is `400 invalid_dpop_proof`

### Requirement: The first proof at refresh binds a public grant
Hearth SHALL bind a grant family that has no key to the key of the valid `DPoP` proof that a public
client sends when it refreshes. Every later refresh MUST prove the same key.

#### Scenario: Another key after the first proof
- **WHEN** a public client binds its grant at refresh and then refreshes with a proof from another key
- **THEN** the second refresh is refused with `401 invalid_token`

### Requirement: Introspection names the key of a bound token
For an active access token, the introspection response SHALL carry `token_type: DPoP` and `cnf.jkt` when
the token is bound, and `token_type: Bearer` without `cnf` otherwise.

#### Scenario: A bound token
- **WHEN** a resource server introspects an access token with `cnf.jkt`
- **THEN** the response carries `token_type: DPoP` and the same `cnf.jkt`

### Requirement: An authorization code can be tied to a key
Hearth SHALL accept `dpop_jkt` (RFC 9449 §10) in an authorization request, a request object and a pushed
request. A valid `DPoP` proof at the pushed-authorization endpoint SHALL have the same effect; it MUST
carry the server's nonce, as at `/token`, or be refused with `400 use_dpop_nonce`. A pushed
request whose proof and `dpop_jkt` name different keys MUST be refused with `400 invalid_dpop_proof`. A
code that is tied to a key MUST be redeemed with a proof from that key, or be refused with
`400 invalid_grant`. A client with `dpop_bound_access_tokens: true` that sends no proof gets
`400 invalid_dpop_proof`.

#### Scenario: Redemption with another key
- **WHEN** a client redeems a code tied to one key with a proof from another key, or with none
- **THEN** the response is `400 invalid_grant`

#### Scenario: A proof at the pushed-authorization endpoint
- **WHEN** a client pushes a request with a valid proof and redeems the code with the same key
- **THEN** the tokens are issued

### Requirement: A request carries one proof
A request whose DPoP proof Hearth checks (the token and pushed-authorization endpoints, the admin and SCIM routes, and every request with a bound access token) MUST be refused with `invalid_dpop_proof` when it has more than one `DPoP` header (RFC 9449 §4.3). `POST /oauth/authorize` SHALL answer `{"allowed": false}` and dynamic registration `401` `unauthorized` instead.

#### Scenario: Two proofs
- **WHEN** a client sends two valid `DPoP` headers to `/token`
- **THEN** the response is `400 invalid_dpop_proof`

## REMOVED Requirements

### Requirement: Bound tokens use the Bearer scheme at resource endpoints
**Reason**: RFC 9449 §7.1 asks for the `DPoP` scheme.
**Migration**: Send a bound access token as `Authorization: DPoP <token>` with the proof.

## MODIFIED Requirements

### Requirement: Token exchange preserves the subject token's DPoP binding
When a token exchange's `subject_token` carries a `cnf.jkt` claim, the request MUST include a `DPoP` proof header whose thumbprint matches that `cnf.jkt`. A sender-constrained subject token presented without a matching proof SHALL be refused with `400 invalid_grant`, both when no proof is sent and when the proof's thumbprint differs. This prevents a stolen DPoP-bound access token from being re-bound to an attacker's key. When a proof is presented, the exchanged token SHALL be bound to the proof's key. A plain Bearer subject token (no `cnf.jkt`) SHALL require no `DPoP` header, unless the client has `dpop_bound_access_tokens: true`. Such a client SHALL send a proof for every exchange; without one the refusal is `400 invalid_dpop_proof`. A bound `actor_token` SHALL need the matching proof as a bound `subject_token` does.

#### Scenario: A bound subject token without a proof
- **WHEN** a client without `dpop_bound_access_tokens` exchanges a `cnf`-bound access token without a `DPoP` header
- **THEN** the response is `400 invalid_grant`

#### Scenario: A bound subject token with another key's proof
- **WHEN** a client exchanges a `cnf`-bound access token with a valid proof from a different key
- **THEN** the response is `400 invalid_grant`

#### Scenario: A bound subject token with the matching proof
- **WHEN** a client exchanges a `cnf`-bound access token with a proof from the key named by its `cnf.jkt`
- **THEN** the exchanged token carries the same `cnf.jkt`

#### Scenario: A plain subject token
- **WHEN** a client without `dpop_bound_access_tokens` exchanges an access token with no `cnf` claim and sends no `DPoP` header
- **THEN** the exchange is processed
