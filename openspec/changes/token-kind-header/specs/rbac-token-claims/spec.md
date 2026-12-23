## ADDED Requirements

### Requirement: The token header names the kind of token
The JOSE header of every access token Hearth issues SHALL carry `typ` `at+jwt` (RFC 9068 §2.1), for every grant, token exchange included. A refresh token's header SHALL carry `rt+jwt`, an ID token's `JWT`, and a capability token's `cap+jwt`. An API that verifies tokens locally SHOULD accept only `at+jwt` (RFC 9068 §4), so a refresh token never works as an access token. Hearth SHALL refuse a token whose header `typ` is not the one for its `token_type` claim.

#### Scenario: A code exchange
- **WHEN** a client exchanges an authorization code with the scope `openid`
- **THEN** the access token's header carries `typ` `at+jwt`, the refresh token's `rt+jwt` and the ID token's `JWT`

#### Scenario: A client-credentials token
- **WHEN** a machine client obtains a token with the `client_credentials` grant
- **THEN** its header carries `typ` `at+jwt`

#### Scenario: The header contradicts the claim
- **WHEN** a token signed by the realm's key carries `typ` `at+jwt` and `token_type` `refresh`
- **THEN** Hearth refuses it

#### Scenario: An access token without a kind
- **WHEN** a token signed by the realm's key carries `typ` `JWT` and `token_type` `access`
- **THEN** Hearth refuses it

#### Scenario: Another kind of token as a bearer token
- **WHEN** a refresh token or an ID token is sent as the bearer token of any endpoint
- **THEN** Hearth refuses it
