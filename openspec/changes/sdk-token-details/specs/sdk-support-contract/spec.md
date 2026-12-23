## ADDED Requirements

### Requirement: Exact reading of a token
Every supported SDK SHALL refuse a token without an `exp` claim with `TokenInvalidError`. It SHALL match claim names exactly, letter case included, and SHALL read scopes only from the `scope` claim. Server middleware SHALL accept the `Bearer` scheme of the `Authorization` header in any letter case.

#### Scenario: Token without exp
- **WHEN** an SDK verifies a correctly signed token that has no `exp` claim
- **THEN** it answers `TokenInvalidError`

#### Scenario: Custom claim with another spelling
- **WHEN** a verified token has the permissions `docs.view`, and a custom claim `Permissions` with `admin`
- **THEN** the token has the permission `docs.view`, and not `admin`

#### Scenario: Lower-case scheme
- **WHEN** a request carries `Authorization: bearer <valid token>`
- **THEN** the middleware accepts the token

### Requirement: Empty values are not left out
`completeLogin` SHALL refuse an empty code verifier with `ConfigurationError`, before any request. A permission check SHALL send an empty organization or resource when the language can tell it from an unset one.

#### Scenario: Lost code verifier
- **WHEN** an application calls `completeLogin` with an empty code verifier
- **THEN** the SDK throws `ConfigurationError`, and sends nothing

#### Scenario: Empty organization
- **WHEN** a TypeScript application calls `authorize()` with `organizationId: ""`
- **THEN** the request carries the empty organization, and Hearth denies it
