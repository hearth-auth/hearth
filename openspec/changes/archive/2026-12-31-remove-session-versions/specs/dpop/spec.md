## MODIFIED Requirements

### Requirement: Resource endpoints enforce the DPoP binding
When a validated access token carries a `cnf.jkt` claim, the endpoints below MUST refuse the request unless it also carries a `DPoP` header whose proof validates against that thumbprint (RFC 9449 §7.2). The check SHALL run before any user lookup, permission resolution or side-effecting work, and SHALL fail closed.

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/userinfo` | OIDC UserInfo (realm from `X-Realm-ID`) |
| `GET` | `/realms/{realm}/userinfo` | OIDC UserInfo (realm-scoped) |
| `GET` | `/v1/me/permissions` | Live effective-permission resolution |
| `POST` | `/oauth/authorize` (decide-permission) | Agent tool-permission decision; fails closed to `{"allowed":false}` on an invalid proof |
| `GET` | `/oauth/consents` | Self-service consent listing |
| `DELETE` | `/oauth/consents/{client_id}` | Self-service consent revocation |
| `POST` | `/register`, `/realms/{realm}/register` | Authenticated DCR with an initial access token |
| `POST` | `/webauthn/register/begin` | WebAuthn credential registration |
| `POST` | `/webauthn/register/complete` | WebAuthn credential registration |
| `GET` | `/webauthn/credentials` | WebAuthn credential listing |
| `DELETE` | `/webauthn/credentials/{credential_id}` | WebAuthn credential deletion |

Tokens without `cnf.jkt` SHALL be unaffected: plain Bearer tokens SHALL keep working at every endpoint above with no `DPoP` header.

#### Scenario: A stolen bound token replayed as a plain Bearer
- **WHEN** a `cnf`-bound access token is sent to `GET /userinfo` without a `DPoP` header
- **THEN** the response is `401` and no user data is returned

#### Scenario: An invalid proof at the decision endpoint
- **WHEN** a `cnf`-bound token reaches `POST /oauth/authorize` with an invalid proof
- **THEN** the response is `{"allowed":false}`

#### Scenario: A plain Bearer token
- **WHEN** a token without `cnf.jkt` is sent to `GET /v1/me/permissions` without a `DPoP` header
- **THEN** the request is served
