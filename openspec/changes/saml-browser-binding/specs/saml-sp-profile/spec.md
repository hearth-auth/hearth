## MODIFIED Requirements

### Requirement: Assertion checks run in a fixed order
After signature verification, the SP SHALL enforce these checks in this order, and SHALL reject a failure with the listed `SamlError` variant:

| Step | Check | Rejection |
|---|---|---|
| 1 | `StatusCode` is `urn:oasis:names:tc:SAML:2.0:status:Success` | `InvalidAuthnRequest` |
| 2 | Exactly one assertion | `Parse` |
| 3 | If the Response carries a `Destination`, it equals the SP ACS URL | `DestinationMismatch` |
| 4 | The assertion's own `Issuer` equals the registered IdP entity ID; a matching Response-level `Issuer` does not substitute for it | `IssuerMismatch` |
| 5 | Audience (see "The assertion's audience restriction names this SP") | `AudienceMismatch` |
| 6 | Validity window | `Expired` |
| 7 | `<Response>`-level `InResponseTo` | `InvalidAuthnRequest` |
| 8 | Bearer `<SubjectConfirmationData>` | as that requirement lists |

#### Scenario: Non-success status
- **WHEN** a signed Response carries a `StatusCode` other than `Success`
- **THEN** the SP rejects it with `InvalidAuthnRequest`

#### Scenario: Wrong `Destination`
- **WHEN** a signed Response names a `Destination` other than the SP's ACS URL
- **THEN** the SP rejects it with `DestinationMismatch`

#### Scenario: Wrong issuer
- **WHEN** a signed Response and its assertion both name an issuer other than the registered IdP entity ID
- **THEN** the SP rejects it with `IssuerMismatch`

#### Scenario: The assertion's own issuer must match
- **WHEN** a signed Response names the registered IdP as its `Issuer`, but its assertion's own `Issuer` names another entity
- **THEN** the SP rejects it with `IssuerMismatch`, and creates no session

### Requirement: A solicited response is bound to its AuthnRequest
The ACS SHALL accept only a response to an `AuthnRequest` that Hearth issued from `begin`; it SHALL NOT accept unsolicited, IdP-initiated SSO. The POST MUST carry the `RelayState` that `begin` issued. The ACS SHALL answer `400` when `RelayState` is missing or names no stored login state, and SHALL consume that state on first use. Before it reads the state, the ACS SHALL require the browser cookie that `begin` set for that `RelayState` (`abuse-prevention` A-48). The SP SHALL pass the ID of the originating `AuthnRequest` as the expected `InResponseTo`. The Response's `InResponseTo` MUST equal it. A mismatch, including a Response with no `InResponseTo` at all, MUST be rejected as `InvalidAuthnRequest`.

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
- **WHEN** an IdP posts an unsolicited response to the ACS with no `RelayState`
- **THEN** the ACS answers `400`, and creates no session

#### Scenario: Another browser
- **WHEN** a response arrives with a valid `RelayState` but without the cookie that `begin` set
- **THEN** the ACS answers `400`, and creates no session
