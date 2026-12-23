## ADDED Requirements

### Requirement: A code over JSON keeps the organization of its token
`/authorize` over JSON SHALL issue a code in the organization context of the Bearer token, and SHALL refuse a request that names another organization with `access_denied`. A user changes the organization in the browser flow.

#### Scenario: A realm token names an organization
- **WHEN** a token without `oid` asks `/authorize` over JSON for `organization=acme`
- **THEN** the response is `access_denied`

#### Scenario: An organization token names none
- **WHEN** a token with `oid` for `acme` asks for a code and names no organization
- **THEN** the tokens from that code carry `oid` for `acme`
