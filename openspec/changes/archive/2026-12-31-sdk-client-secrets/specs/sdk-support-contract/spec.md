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

## MODIFIED Requirements

### Requirement: Device authorization flow
Every SDK MUST implement the device authorization flow (RFC 8628) for devices and CLI tools with limited input: `startDeviceFlow(scope?: string) → DeviceAuthorizationResponse`, plus a poll method.

`startDeviceFlow` posts `client_id={clientId}[&client_secret={clientSecret}][&scope={scope}]`, form-encoded, to the discovered `device_authorization_endpoint`. Hearth advertises that endpoint as `{issuer}/device_authorization`. `DeviceAuthorizationResponse` SHALL expose:

| Field | Type | Notes |
|---|---|---|
| `device_code` | string | Opaque code passed to the poll method |
| `user_code` | string | Short code the user enters at `verification_uri` |
| `verification_uri` | string | URL the user visits to authorize |
| `verification_uri_complete` | string | `verification_uri` with `user_code` filled in, when the server provides it |
| `expires_in` | int | Seconds until the device code expires |
| `interval` | int | Minimum polling interval in seconds |

Every poll posts `grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={deviceCode}&client_id={clientId}[&client_secret={clientSecret}]`, form-encoded, to the discovered `token_endpoint`. The TypeScript, Go and Python SDKs send the secret on both calls when one is configured; the PHP SDK sends `client_id` only. The poll method has two shapes:

- **TypeScript and PHP** `pollDeviceToken(deviceCode, interval)` poll until the user decides. They MUST wait `interval` seconds between polls; on `authorization_pending`, keep polling without surfacing an error; on `slow_down`, add 5 s to the interval per occurrence, and keep polling.
- **Go and Python** `PollDeviceToken(ctx, deviceCode)` and `poll_device_token(device_code, client_id=None)` make one poll per call. They return `nil` or `None` on `authorization_pending` or `slow_down`. The caller waits and calls again.

On `expired_token`, every SDK MUST raise `TokenExpiredError`.

#### Scenario: User approves after two polls
- **WHEN** the token endpoint answers `authorization_pending` twice, then a token, to the TypeScript or PHP `pollDeviceToken`
- **THEN** `pollDeviceToken` returns the `TokenResponse`, and surfaces no error for the pending answers

#### Scenario: Slow down
- **WHEN** the token endpoint answers `slow_down` to a TypeScript or PHP poll at a 5 s interval
- **THEN** the SDK waits 10 s before the next poll

#### Scenario: Go and Python pending poll
- **WHEN** the token endpoint answers `authorization_pending` to a Go or Python poll
- **THEN** the call returns `nil` or `None`, and no error

#### Scenario: Device code expires
- **WHEN** the token endpoint answers `expired_token`
- **THEN** the poll raises `TokenExpiredError`
