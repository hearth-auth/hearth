## MODIFIED Requirements

### Requirement: Account and realm-feed endpoints take first-party tokens only
Endpoints that act with the user's full authority over their own account SHALL judge the client the token was issued to (RFC 9068 `client_id`; none means a first-party session token). `GET /oauth/consents`, `POST /webauthn/register/begin`, `POST /webauthn/register/complete`, `GET /webauthn/credentials`, `DELETE /webauthn/credentials/{credential_id}` and the DCR initial access token (`POST /register`, both forms) SHALL refuse a third-party client's token with `403`, whatever permissions the realm's claim profile released to it. `DELETE /oauth/consents/{client_id}` SHALL refuse a third-party client's token unless `client_id` is that client itself.

#### Scenario: A third-party app lists the user's consents
- **WHEN** a third-party client's token calls `GET /oauth/consents`
- **THEN** the response is `403`

#### Scenario: A third-party app registers a passkey
- **WHEN** a third-party client's token calls `POST /webauthn/register/begin`
- **THEN** the response is `403`

#### Scenario: An app disconnects itself
- **WHEN** a third-party client's token calls `DELETE /oauth/consents/{client_id}` with its own `client_id`
- **THEN** the consent is revoked

#### Scenario: An app revokes consent to another app
- **WHEN** a third-party client's token calls `DELETE /oauth/consents/{client_id}` naming another client
- **THEN** the response is `403`
