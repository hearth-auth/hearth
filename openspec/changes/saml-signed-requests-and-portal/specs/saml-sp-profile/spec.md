## RENAMED Requirements

- FROM: `### Requirement: SP metadata publishes the signing certificate and unsigned AuthnRequests`
- TO: `### Requirement: SP metadata publishes the signing certificate`

## MODIFIED Requirements

### Requirement: SP metadata publishes the signing certificate
The SP metadata SHALL publish the realm's RSA signing certificate. It SHALL declare `AuthnRequestsSigned` as `true` when the connector sets `sign_authn_requests`, and as `false` otherwise. When the realm's key cannot be read, the endpoint SHALL answer an error and no metadata.

#### Scenario: Metadata is fetched
- **WHEN** an operator fetches `GET /ui/realms/{realm}/federation/saml/metadata` for a configured SAML IdP
- **THEN** the metadata carries the realm's RSA signing certificate
- **AND** `AuthnRequestsSigned` has the value of the connector's `sign_authn_requests`

### Requirement: A solicited response is bound to its AuthnRequest
The ACS SHALL accept only a response to an `AuthnRequest` that Hearth issued from `begin`; it SHALL NOT accept an unsolicited response. A message from the IdP's portal can only start a sign-in (see "A portal message starts a sign-in and is never accepted"). The POST MUST carry the `RelayState` that `begin` issued. The ACS SHALL answer `400` when `RelayState` is missing or names no stored login state (a browser goes to the realm's login page instead), and SHALL consume that state on first use. Before it reads the state, the ACS SHALL require the browser cookie that `begin` set for that `RelayState` (`abuse-prevention` A-48). The SP SHALL pass the ID of the originating `AuthnRequest` as the expected `InResponseTo`. The Response's `InResponseTo` MUST equal it. A mismatch, including a Response with no `InResponseTo` at all, MUST be rejected as `InvalidAuthnRequest`.

#### Scenario: Matching `InResponseTo`
- **WHEN** the Response's `InResponseTo` equals the ID of the `AuthnRequest` Hearth issued
- **THEN** the `InResponseTo` check passes

#### Scenario: Forged `InResponseTo`
- **WHEN** the Response's `InResponseTo` names a different request ID
- **THEN** the SP rejects it with `InvalidAuthnRequest`

#### Scenario: Unsolicited response where a request is expected
- **WHEN** Hearth issued an `AuthnRequest` and the Response carries no `InResponseTo`
- **THEN** the SP rejects it with `InvalidAuthnRequest`

#### Scenario: IdP-initiated response
- **WHEN** an IdP posts an unsolicited response to the ACS with no `RelayState`, and its connector does not set `portal_sign_in`
- **THEN** the ACS refuses the message, and creates no session

#### Scenario: Another browser
- **WHEN** a response arrives with a valid `RelayState` but without the cookie that `begin` set
- **THEN** the ACS refuses the message, and creates no session

## ADDED Requirements

### Requirement: AuthnRequests are signed when the connector asks
When the connector sets `sign_authn_requests`, Hearth SHALL sign the `AuthnRequest` as the HTTP-Redirect binding defines: RSA-SHA256 over the query string as sent, `SAMLRequest`, `RelayState` and `SigAlg` in that order, in the parameter `Signature`. The key SHALL be the realm's SAML key, whose certificate the SP metadata publishes. When the key cannot be read, `begin` SHALL answer an error, and SHALL NOT send an unsigned request. The default is `false`.

#### Scenario: A signed request
- **WHEN** a browser requests `begin` for a connector with `sign_authn_requests: true`
- **THEN** the signature in the redirect verifies with the certificate in the SP metadata

#### Scenario: The default
- **WHEN** the connector does not set `sign_authn_requests`
- **THEN** the redirect carries no `SigAlg` and no `Signature`

### Requirement: A portal message starts a sign-in and is never accepted
A posted response that no sign-in of this browser is waiting for is a portal message when it has no `InResponseTo`. When exactly one SAML connector of the realm sets `portal_sign_in` and has the message's `Issuer` as its entity ID, the ACS SHALL start a sign-in with that connector, as `begin` does. The ACS SHALL use nothing else of the message, neither the subject nor the `RelayState`. In every other case it SHALL answer `400`, or send a browser to the realm's login page. The default of `portal_sign_in` is `false`.

A portal message that starts a sign-in SHALL set the cookie `hearth_saml_portal_<connector id>` for 60 seconds. A portal message that arrives with the cookie of the connector that it names SHALL be refused in the same way. An accepted sign-in SHALL clear the cookie of its connector.

#### Scenario: A tile in the portal
- **WHEN** the IdP's portal posts a message to the ACS, and the connector sets `portal_sign_in`
- **THEN** the browser is sent to the IdP with a new `AuthnRequest`
- **AND** the session that follows belongs to the user whom the IdP names in its answer to that request, whatever the portal message said

#### Scenario: The provider answers with another portal message
- **WHEN** a second portal message arrives from the same browser within 60 seconds, and no sign-in was accepted in between
- **THEN** the ACS refuses the message

#### Scenario: Two connectors for one provider
- **WHEN** two connectors with `portal_sign_in` have the message's `Issuer` as their entity ID
- **THEN** the ACS refuses the message

### Requirement: The portal round counts per connector
The refusal of a second portal message within 60 seconds SHALL apply to the connector that the first message named, and to no other connector.

#### Scenario: Two portals in one browser
- **WHEN** a portal message of one connector started a sign-in, and a message of another connector arrives
- **THEN** the second one starts a sign-in too
