## ADDED Requirements

### Requirement: Only access tokens verify
When it verifies a token locally, a supported SDK SHALL accept only the header `typ` `at+jwt` or `application/at+jwt`, in any letter case (RFC 9068 §4). It SHALL refuse every other value, and a header without `typ`, with `TokenInvalidError`. The rule covers the TypeScript, Python and Go SDKs.

#### Scenario: Access token
- **WHEN** `verifyToken()` receives a valid token whose header carries `typ` `at+jwt`
- **THEN** it returns the claims

#### Scenario: Refresh token as a bearer token
- **WHEN** a request in embedded mode carries a refresh token, signed by the realm's key, in `Authorization: Bearer`
- **THEN** the middleware answers `401`, and the handler does not run

#### Scenario: Header without a kind
- **WHEN** `verifyToken()` receives a token, signed by the realm's key, whose header has no `typ`
- **THEN** it throws `TokenInvalidError`
