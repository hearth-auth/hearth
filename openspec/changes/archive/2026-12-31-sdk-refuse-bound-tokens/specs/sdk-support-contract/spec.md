## ADDED Requirements

### Requirement: Sender-bound tokens are refused
Until an SDK checks proofs of possession, it SHALL refuse an access token that carries a `cnf` claim (RFC 9449 `cnf.jkt` included). `verifyToken()` SHALL throw `TokenInvalidError`. The middleware SHALL answer `401` in embedded, introspection and decision mode, whatever Hearth answers, and the answer SHALL say that the SDK does not check DPoP proofs. A `DPoP` header on the request SHALL NOT change this. The rule covers the TypeScript, Python and Go SDKs.

#### Scenario: Bound token without a proof
- **WHEN** a request carries a valid token with `cnf.jkt` in `Authorization: Bearer`, and no `DPoP` header
- **THEN** the middleware answers `401` in every mode, and the handler does not run

#### Scenario: Bound token with a proof
- **WHEN** the same request also carries a `DPoP` header
- **THEN** the middleware answers `401`, because the SDK does not check the proof

#### Scenario: Unbound token
- **WHEN** a request carries a valid token without `cnf`
- **THEN** this rule does not apply, and the token is checked as before
