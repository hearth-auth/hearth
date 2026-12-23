## ADDED Requirements

### Requirement: A confidential client authenticates on every grant
When a client secret is configured, the TypeScript, Python and Go SDKs SHALL send it on the authorization code exchange, the refresh, the client credentials grant, the device authorization request and every device poll. An SDK SHALL NOT send its secret in a request that names another `client_id`. A public client's request SHALL carry `client_id` alone. A device call without a `client_id` SHALL raise `ConfigurationError` before any request. An SDK that uses HTTP Basic SHALL form-encode the client ID and the secret before Base64 (RFC 6749 §2.3.1).

#### Scenario: Confidential client in the device flow
- **WHEN** a client with a secret calls `startDeviceFlow()` and then polls
- **THEN** both requests carry `client_id` and `client_secret`, and Hearth answers neither with `invalid_client`

#### Scenario: Confidential client in a Go web app
- **WHEN** an application configures `WithClientCredentials(id, secret)`, and calls `CompleteLogin` and `RefreshTokens`
- **THEN** both calls return tokens

#### Scenario: Secret with reserved characters
- **WHEN** the client secret is `a+b%41`, and the TypeScript SDK introspects a token
- **THEN** Hearth accepts the client

### Requirement: Passkey registration sends the user's token
The calls that begin and complete a passkey registration SHALL send the access token of the user who registers the passkey as a bearer token. Without a token, the Python SDK SHALL raise `ConfigurationError` before any request.

#### Scenario: Python passkey registration
- **WHEN** an application calls `webauthn_register_begin` with a user's `access_token` and a step-up proof, and then `webauthn_register_complete`
- **THEN** both requests carry the token, and the passkey is registered
