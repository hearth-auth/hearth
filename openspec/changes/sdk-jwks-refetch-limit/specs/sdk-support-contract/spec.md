## MODIFIED Requirements

### Requirement: JWKS cache rules
Every SDK SHALL cache the realm's JWKS keys. On a token whose `kid` is not cached, the SDK SHALL re-fetch the JWKS once. The Go, Python and TypeScript SDKs SHALL make such a re-fetch at most once per 10 seconds for all unknown `kid` values together, because anyone can send tokens that name unknown keys; a re-fetch that failed does not count. Callers that need a fetch at the same time SHALL share it. When the `kid` is still absent, the token is bad, and the SDK SHALL throw `TokenInvalidError`. When the Go, Python or TypeScript SDK verifies a token's signature, a token whose header has no `kid` is bad too; in introspection and decision mode Hearth judges the signature. The SDK SHALL use `JWKSFetchError` for a JWKS endpoint that is unreachable, or that answers with an error status or an invalid document, and never for an unknown `kid`. The cache lifetime differs per SDK:

| SDK | Keys absent from the latest fetch | Cache lifetime |
|---|---|---|
| Go, Python | Dropped: each fetch replaces the whole key set | `Cache-Control: max-age` of the JWKS response, capped at 24 hours. The configured TTL (default 5 min) applies when the response has no `max-age`. |
| PHP | Kept | The configured `jwksTtl` when set; otherwise `Cache-Control: max-age`; otherwise 5 min. Capped at 24 hours. |
| TypeScript | Dropped: each fetch replaces the whole key set | The configured `jwksTtl` (ms), default 5 min. `Cache-Control` is not read. |

#### Scenario: Key rotation
- **WHEN** Hearth starts signing with a new key, and the SDK receives a token whose `kid` is not cached
- **THEN** the SDK re-fetches the JWKS once, and verifies the token with the new key

#### Scenario: Withdrawn key
- **WHEN** the Go, Python or TypeScript SDK holds a key that Hearth no longer publishes, and the cache lifetime has passed
- **THEN** a token signed with that key fails with `TokenInvalidError`, without a restart of the process

#### Scenario: Token without a kid
- **WHEN** the Go, Python or TypeScript SDK verifies a token whose header has no `kid`, and the JWKS holds one key
- **THEN** the SDK throws `TokenInvalidError`

#### Scenario: Unknown kid after one re-fetch
- **WHEN** a token's header `kid` is replaced with a `kid` that the JWKS does not publish
- **THEN** the SDK re-fetches once, then throws `TokenInvalidError`, not `JWKSFetchError`

#### Scenario: JWKS endpoint unreachable
- **WHEN** the JWKS endpoint does not answer
- **THEN** the SDK throws `JWKSFetchError`

#### Scenario: Long max-age is capped
- **WHEN** the Go, Python or PHP SDK gets a JWKS response with `Cache-Control: max-age=172800`
- **THEN** the SDK fetches the JWKS again after at most 24 hours

#### Scenario: TypeScript uses its own TTL
- **WHEN** the TypeScript SDK gets a JWKS response with `Cache-Control: max-age=60`, and no `jwksTtl` is configured
- **THEN** the SDK keeps the key set for 5 min

#### Scenario: Regression — unreachable JWKS in TypeScript and PHP
- **WHEN** the TypeScript or PHP SDK verifies a token, and the JWKS endpoint refuses the connection
- **THEN** the SDK throws `JWKSFetchError` (PHP `JWKSFetchException`), not a raw fetch error or `NetworkException`

#### Scenario: Many unknown kids
- **WHEN** the Go, Python or TypeScript SDK holds the key set, and verifies 20 tokens within 10 seconds that each name a different unknown `kid`
- **THEN** each fails with `TokenInvalidError`, and the SDK re-fetches the JWKS once

#### Scenario: Rotation during a pause
- **WHEN** a token names a new key less than 10 seconds after a re-fetch for an unknown `kid`
- **THEN** it can fail with `TokenInvalidError` until the 10 seconds are over, and then verifies
