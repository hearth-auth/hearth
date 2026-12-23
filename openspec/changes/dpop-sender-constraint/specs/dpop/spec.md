## ADDED Requirements

### Requirement: The Authorization scheme matches the token
An access token with `cnf.jkt` MUST be sent as `Authorization: DPoP <token>` (RFC 9449 §7.1), and an
access token without it as `Authorization: Bearer <token>`. Hearth SHALL refuse any other pairing with
`401 invalid_token`, at the admin and SCIM routes too. The scheme name SHALL be compared without regard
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
When the validation of an access token at an admin or SCIM route fails for any reason, and the token
names a `cnf.jkt`, the request MUST be refused before the handler runs.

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
When a public client refreshes a grant family that has no key and sends a valid `DPoP` proof, Hearth
SHALL bind the family to the key of that proof. Every later refresh MUST prove the same key.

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
`400 invalid_grant`.

#### Scenario: Redemption with another key
- **WHEN** a client redeems a code tied to one key with a proof from another key, or with none
- **THEN** the response is `400 invalid_grant`

#### Scenario: A proof at the pushed-authorization endpoint
- **WHEN** a client pushes a request with a valid proof and redeems the code with the same key
- **THEN** the tokens are issued

### Requirement: A request carries one proof
A request with more than one `DPoP` header MUST be refused with `invalid_dpop_proof` (RFC 9449 §4.3).

#### Scenario: Two proofs
- **WHEN** a client sends two valid `DPoP` headers to `/token`
- **THEN** the response is `400 invalid_dpop_proof`

## REMOVED Requirements

### Requirement: Bound tokens use the Bearer scheme at resource endpoints
**Reason**: RFC 9449 §7.1 asks for the `DPoP` scheme.
**Migration**: Send a bound access token as `Authorization: DPoP <token>` with the proof.
