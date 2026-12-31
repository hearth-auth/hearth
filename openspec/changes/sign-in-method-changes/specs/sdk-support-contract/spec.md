## MODIFIED Requirements

### Requirement: Magic-link request
Every SDK MUST expose `requestMagicLink(email: string) → void`, which starts passwordless sign-in. Every SDK MUST also offer to send a return target, the authorization URL at which the sign-in goes on: TypeScript `requestMagicLink(email, { returnTo })`, Go `RequestMagicLinkTo(ctx, email, returnTo)`, Python `request_magic_link(email, return_to=...)`, PHP `requestMagicLink($email, $returnTo)`.

- It MUST send `POST` with the JSON body `{"email": "<address>"}` to `/v1/{realm}/auth/magic-link`. With a return target, the body is `{"email": "<address>", "return_to": "<authorization URL>"}`. The endpoint is Hearth-specific, and is not in the discovery document. `{realm}` is the name or the ID of the realm; a realm with that name wins. The ID reaches only a realm that its name reaches. The URL differs per SDK: PHP posts to `{base_url}/v1/{realm_slug}/auth/magic-link` and takes the slug from `issuerUrl`; TypeScript posts to `{issuerUrl}/v1/{realmId}/auth/magic-link` and throws `ConfigurationError` without a configured `realmId`; Go posts to `{baseURL}/v1/{realmID}/auth/magic-link`; Python posts to `{base_url}/v1/{realm_id}/auth/magic-link`.
- It MUST treat any `202` answer as success, and surface no further detail.
- It MUST NOT raise a "user not found" or similar error for an unknown email. The server answers `202 Accepted` whether the email is registered or not (enumeration resistance), and the SDK passes that through unchanged.
- It MUST surface HTTP `429 Too Many Requests` as a typed error that carries the status: PHP `RateLimitException` (with the `Retry-After` value), TypeScript `OAuthFlowError` with `statusCode: 429`, Go `*APIError` with `StatusCode: 429`, Python `HearthError` with `status_code: 429`.

When the user opens the link in a browser, Hearth validates it and sets a session cookie; that path needs no further SDK call.

#### Scenario: Unknown email
- **WHEN** the application calls `requestMagicLink("nobody@example.com")` for an address with no account
- **THEN** the server answers `202`, and the method returns without an error

#### Scenario: Return target
- **WHEN** the application asks for a magic link with an authorization URL as return target
- **THEN** the body holds that URL in `return_to`

#### Scenario: Rate limited
- **WHEN** the magic-link endpoint answers `429`
- **THEN** the SDK raises its typed error, and the error carries status `429`

#### Scenario: Realm named by its ID
- **WHEN** an SDK that is configured with the realm ID sends the request
- **THEN** the server answers as it does for the realm name
