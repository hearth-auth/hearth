## MODIFIED Requirements

### Requirement: Magic-link exchange
Every SDK SHALL expose `exchangeMagicLink(token: string) → TokenResponse`, which redeems the opaque token from a magic link. It posts `grant_type=urn:hearth:grant-type:magic-link&token={magicToken}&client_id={clientId}[&client_secret={clientSecret}]`, form-encoded, to the discovered `token_endpoint`. The server answers `401 invalid_client` when `client_id` is missing. The grant-type wire value is `urn:hearth:grant-type:magic-link`, and the token parameter is `token`.

#### Scenario: Redeem a link
- **WHEN** the application calls `exchangeMagicLink` with the token from a fresh magic link
- **THEN** the SDK returns a `TokenResponse`

### Requirement: Client registration calls
An SDK that exposes client registration SHALL send the credential that each route requires; neither route is anonymous by default.

| Route | Credential | Success |
|---|---|---|
| `POST /clients` (admin) | `Authorization: Bearer <token>` carrying `hearth.clients.admin` (or `hearth.admin`) in the realm, plus `X-Realm-ID` | `201` with the proto `OAuthClient` (`client_id`, `client_name`, …), plus a generated `client_secret`, once, when `token_endpoint_auth_method` is `client_secret_basic` or `client_secret_post` |
| `registration_endpoint` from discovery (RFC 7591, for example `/realms/{name}/register`) | Set by the realm's `dcr_policy`: `disabled` (default) answers `403`; `open` needs none; `authenticated` needs an RFC 7591 §3.1 initial access token (a realm token carrying `hearth.clients.admin`) as `Authorization: Bearer` | `201` with `client_id` and a generated `client_secret` |

- The admin route answers `401 missing authorization header` without a token. SDKs MUST send the caller's token: the client's configured access token, or an explicit token argument. Adding that argument MUST NOT break existing callers where the language allows it (optional or variadic parameter).
- The admin route's body is the proto `RegisterClientRequest`. The name key is `client_name`; the server rejects an unknown `name` key with `422`. `trust_level` is `CLIENT_TRUST_LEVEL_FIRST_PARTY` or `CLIENT_TRUST_LEVEL_THIRD_PARTY`, and `access_token_authorization` is `EMBEDDED`, `INTROSPECTION` or `DECISION`. The server takes the spellings `first_party`, `third_party`, `embedded`, `introspection` and `decision` too.
- SDKs MUST treat `201 Created` as success.
- SDKs SHOULD let the caller pass `token_endpoint_auth_method` (`client_secret_basic`, `client_secret_post`, `private_key_jwt`, `none`). They MUST surface the `client_secret` of the create response: it is the only time the server returns the generated secret. The server refuses a caller-chosen `client_secret` on these routes with `422`.
- `POST /admin/applications/{id}/regenerate-secret` returns the client record with a new `client_secret`, once; the old secret stops working at once. SDKs MUST offer it on their admin client: `regenerateClientSecret` (TypeScript, PHP), `RegenerateClientSecret` (Go), `regenerate_client_secret` (Python).
- An RFC 7591 registration method MUST accept an optional initial access token, and send it as `Authorization: Bearer` when it is given.

#### Scenario: Admin registration without a token
- **WHEN** an SDK registers a client through `POST /clients` without a token
- **THEN** the server answers `401 missing authorization header`

#### Scenario: Generated secret surfaced once
- **WHEN** an SDK registers a client with `token_endpoint_auth_method: client_secret_post`, and the server answers `201`
- **THEN** the SDK returns the generated `client_secret` to the caller

#### Scenario: Secret regenerated
- **WHEN** an admin calls `regenerateClientSecret` for a client
- **THEN** the SDK returns the new `client_secret`, and the old secret no longer authenticates
