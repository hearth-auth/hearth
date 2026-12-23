## ADDED Requirements

### Requirement: One signed assertion works once
The server SHALL accept the `jti` of a signed assertion once in a realm, whether the assertion authenticates a client or is presented as a `jwt-bearer` grant.

#### Scenario: An assertion is presented in the other role
- **WHEN** an assertion that authenticated a client is presented as a `jwt-bearer` grant, or the reverse
- **THEN** the server refuses it as already used
