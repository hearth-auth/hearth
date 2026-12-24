## ADDED Requirements

### Requirement: Token exchange issues access tokens only
The token exchange grant SHALL accept a request without `requested_token_type`, or with
`urn:ietf:params:oauth:token-type:access_token`. It SHALL refuse every other value with
`400 invalid_request` and issue no token.

#### Scenario: A client asks for a refresh token
- **WHEN** an exchange names `requested_token_type=urn:ietf:params:oauth:token-type:refresh_token`
- **THEN** the answer is `400` with `error=invalid_request`
- **AND** no token is issued
