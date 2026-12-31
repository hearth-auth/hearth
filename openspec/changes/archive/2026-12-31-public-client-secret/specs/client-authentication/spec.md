## MODIFIED Requirements

### Requirement: Device-grant endpoints authenticate confidential clients like the code grant
On the device authorization request (RFC 8628 §3.1) and the device access token request (RFC 8628 §3.4), a confidential client SHALL be authenticated with the same rule the `authorization_code` grant applies. HTTP Basic SHALL take precedence; a body `client_secret` is the `client_secret_post` fallback. A missing or wrong secret SHALL return `401 invalid_client`. A public client sends no secret. A `private_key_jwt` client SHALL present `client_assertion_type` and `client_assertion` on both endpoints, in a form or a JSON body, verified as at the token endpoint.

#### Scenario: A confidential client requests a device code without its secret
- **WHEN** a confidential client posts to `/realms/{realm}/device_authorization` without a secret
- **THEN** the response is `401 invalid_client`

#### Scenario: A private_key_jwt client polls for the device token
- **WHEN** a `private_key_jwt` client polls the token endpoint with the `device_code` grant and a valid assertion
- **THEN** the client is authenticated

## ADDED Requirements

### Requirement: A public client that presents a secret is refused
Every endpoint that authenticates a client (`/token`, `/revoke`, `/introspect`, `/device_authorization`, `/as/par` and their realm twins) SHALL answer `401 {"error":"invalid_client"}` to a public client that names itself and presents a non-empty `client_secret`, in HTTP Basic or in the body. An empty secret counts as none.

#### Scenario: A public client sends a secret with a refresh
- **WHEN** a public client posts `grant_type=refresh_token` with its `client_id` and a `client_secret`
- **THEN** the response is `401 invalid_client`

#### Scenario: A public client sends an empty secret
- **WHEN** a public client sends HTTP Basic with its `client_id` and an empty password
- **THEN** the request is handled as one without a secret
