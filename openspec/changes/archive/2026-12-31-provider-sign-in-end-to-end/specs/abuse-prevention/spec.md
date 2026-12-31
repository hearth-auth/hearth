## MODIFIED Requirements

### Requirement: A-48 Federation state bound to the browser
Starting a federated login SHALL bind the opaque `state` to the starting browser, and the callback SHALL refuse a `state` presented without that binding (fail-closed, no fallback). At start the server SHALL draw a random `state` token (256 bits; 128 bits for a SAML `RelayState`), compute `HMAC-SHA256(cookie_secret, "fed-state-bind|" || state_token)`, and set it in a `hearth_fed_bind` cookie (on a secure request `__Host-hearth_fed_bind`) with `HttpOnly; Path=/; Max-Age=600` and a `SameSite` value chosen by how the IdP returns. A connector whose answer arrives as a cross-site POST, that is Apple and every SAML connector, SHALL get `SameSite=None; Secure`, because a `Lax` cookie is not sent on a cross-site POST. Any other connector SHALL get `SameSite=Lax; Secure` on a secure request and `SameSite=Lax` otherwise, because its callback is a top-level cross-origin navigation. The cookie SHALL carry only the MAC tag, never the `state` value. The HMAC key SHALL be the server-wide 32-byte `cookie_secret`, and the `"fed-state-bind|"` prefix SHALL separate this MAC from every other cookie MAC. The callback SHALL compare the MAC in constant time, and a missing or wrong cookie SHALL redirect with `303` to the realm's login page with `error=federation_failed`. For SAML the `state` is the `RelayState`, and the ACS SHALL answer a missing or wrong cookie with `400` and `HEARTH_SAML_INVALID`. A refused request SHALL NOT use up the stored login state. The upstream redirect SHALL complete within the 10-minute cookie lifetime.

#### Scenario: The callback arrives without the cookie
- **WHEN** a browser that did not start the flow calls the callback with a valid `state` and code
- **THEN** it is redirected to `/ui/realms/{realm}/login?error=federation_failed` and no session is created

#### Scenario: A cookie from another flow
- **WHEN** the callback carries a `hearth_fed_bind` cookie computed for a different `state`
- **THEN** the callback is refused

#### Scenario: A forged MAC
- **WHEN** the cookie carries a MAC computed with a different secret
- **THEN** the callback is refused

#### Scenario: A SAML response arrives from another browser
- **WHEN** a browser that did not start the flow posts a valid SAML response with its `RelayState` to the ACS
- **THEN** the ACS answers `400`, sets no cookie and creates no session
- **AND** the browser that started the flow can still complete it

## ADDED Requirements

### Requirement: The binding cookie cannot be set by another host
On a secure request the cookie that binds a login state to the browser SHALL be named `__Host-hearth_fed_bind`, and only that name SHALL be read. On a request without TLS it SHALL be named `hearth_fed_bind`.

#### Scenario: A cookie from a sibling host
- **WHEN** a secure callback carries a matching MAC only in a cookie named `hearth_fed_bind`
- **THEN** the callback is refused
