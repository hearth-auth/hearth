## MODIFIED Requirements

### Requirement: JWT validation steps
`verifyToken()` SHALL run these six checks on every token:

| # | Check | Error on failure |
|---|---|---|
| 1 | The signature verifies against the cached JWKS. | `TokenInvalidError` |
| 2 | `exp` is not in the past. | `TokenExpiredError` |
| 3 | `iss` equals the configured issuer (TypeScript and PHP `issuerUrl`, Go `baseURL`, Python `base_url` or the `issuer_url` argument). The issuer in the discovery document does not replace it. TypeScript and Go answer `DiscoveryError` when the discovery document names another issuer than the configured one. | `TokenIssuerError` |
| 4 | `aud` contains the configured `audience`: the name of the API that verifies the token (RFC 9068 §4). It defaults to `hearth`, the audience Hearth mints when a client names no resource; an API registered as a protected resource sets its resource URI. The check is always on. Server SDKs only. An ID token is checked against the client ID instead (OIDC Core §3.1.3.7). | `TokenAudienceError` |
| 5 | `iat` is not in the future. | `TokenNotYetValidError` |
| 6 | When `nbf` is present, `now` is not before `nbf`. | `TokenNotYetValidError` |

The SDK need not run the checks in this order. A token with two faults (for example expired and with the wrong issuer) MAY get either error, and different SDKs MAY answer differently. A token with one fault SHALL get the same error in every SDK.

#### Scenario: Expired token
- **WHEN** an SDK verifies an access token presented after its `exp` plus the 5 s clock skew
- **THEN** the SDK throws `TokenExpiredError`

#### Scenario: Wrong audience
- **WHEN** the SDK is configured with audience `not-hearth`, and verifies a token issued for `hearth`
- **THEN** the SDK throws `TokenAudienceError`

#### Scenario: Wrong issuer with the same keys
- **WHEN** the SDK is configured with the realm reached as `localhost`, and verifies a token whose `iss` names `127.0.0.1`
- **THEN** Python throws `TokenIssuerError`, although the signature verifies
- **AND** TypeScript and Go throw `DiscoveryError`, because the discovery document names another issuer

#### Scenario: Token not yet valid
- **WHEN** the SDK verifies a token whose `nbf` is 60 s in the future
- **THEN** the SDK throws `TokenNotYetValidError`

#### Scenario: One fault, same error everywhere
- **WHEN** the supported SDKs verify the same token, which has exactly one fault, under a correct configuration
- **THEN** all of them throw the same error type

#### Scenario: TypeScript rejects a future `iat`
- **WHEN** the TypeScript SDK verifies a token whose `iat` is 60 s in the future
- **THEN** the SDK throws `TokenNotYetValidError`

#### Scenario: Every SDK checks the audience by default
- **WHEN** an SDK is configured with no `audience` and no per-call audience, and verifies a token whose `aud` is `other-api`
- **THEN** the SDK throws `TokenAudienceError`, because the default audience is `hearth`

#### Scenario: A protected resource sets its audience
- **WHEN** an SDK is configured with `audience` `https://api.example.com`, and verifies a token minted with `resource=https://api.example.com`
- **THEN** the audience check passes

## ADDED Requirements

### Requirement: SDKs validate tokens with a standard JOSE library
Each SDK SHALL verify token signatures and the standard time, issuer and audience claims through a widely used JOSE library that supports EdDSA/Ed25519. An SDK SHALL NOT contain its own signature-verification code. Decoding a JWKS key, and checks that the library does not offer, MAY be the SDK's own code.

#### Scenario: Ed25519 token validates
- **WHEN** an SDK validates a Hearth access token signed with Ed25519
- **THEN** the library verifies the signature, and the SDK returns the claims

#### Scenario: Tampered token fails
- **WHEN** an SDK validates a token whose payload was changed after signing
- **THEN** the SDK returns a validation error, and no claims

#### Scenario: Unsigned token fails
- **WHEN** an SDK validates a token whose header says `alg: none`
- **THEN** the SDK returns a validation error, and no claims

#### Scenario: No handwritten signature check remains
- **WHEN** the SDK source is searched for a direct Ed25519 verify call (`ed25519.Verify`, `Ed25519PublicKey.verify`, `sodium_crypto_sign_verify_detached`)
- **THEN** no call is found outside the JOSE library

### Requirement: Admin clients are generated from OpenAPI
Each SDK's admin API client SHALL be generated from `docs/api/openapi.json`. Handwritten code SHALL wrap it, not duplicate it.

#### Scenario: OpenAPI change reaches every SDK
- **WHEN** an admin endpoint is added to `docs/api/openapi.json` and the generators run
- **THEN** each SDK's generated client contains the new call, and CI fails if a committed client is stale

### Requirement: One shared conformance harness tests every SDK
One end-to-end harness SHALL run the same scenarios against every supported SDK, against a live Hearth server. A scenario MAY name the SDKs it applies to, with the reason.

#### Scenario: Shared scenario fails in one SDK
- **WHEN** one SDK gives a different result from the others for a harness scenario
- **THEN** the harness job fails and names the SDK and the scenario

#### Scenario: Server-issued token in every SDK
- **WHEN** the harness mints an access token from a live `--dev` server and gives it to each SDK
- **THEN** every SDK in the harness returns the same subject, scopes and permissions
