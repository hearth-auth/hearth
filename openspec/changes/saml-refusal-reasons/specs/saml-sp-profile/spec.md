## ADDED Requirements

### Requirement: An answer without an assertion is reported with its cause
If a Response carries no `Assertion`, the SP SHALL refuse it, and the server log and the `saml_login_failed` audit event SHALL name the cause:

- If the `StatusCode` is not `Success`, the reason SHALL be `provider_refused`, and the log SHALL name the status and the status inside it. A status that is not a SAML 2.0 status name SHALL be logged as "unknown status", because this part of the answer is not signed.
- If the Response carries an `EncryptedAssertion`, or no assertion at all, the reason SHALL be `parse`, and the log SHALL say which.

If the provider refused the sign-in, the answer SHALL lead to the login page of the realm with `error=federation_denied`. For every other cause a browser SHALL return to the login page, and a caller that does not accept `text/html` SHALL get the error code `HEARTH_SAML_INVALID`.

#### Scenario: The provider refuses the request
- **WHEN** the IdP posts a Response with the status `Requester` and the inner status `InvalidNameIDPolicy`, and no assertion
- **THEN** the audit event has the reason `provider_refused`
- **AND** the log line names `Requester, InvalidNameIDPolicy`
- **AND** the browser returns to the login page of the realm

#### Scenario: The assertion is encrypted
- **WHEN** the IdP posts a Response whose only assertion is an `EncryptedAssertion`
- **THEN** the log line says that encrypted content is not supported

## MODIFIED Requirements

### Requirement: Assertion checks run in a fixed order
After signature verification, the SP SHALL enforce these checks in this order, and SHALL reject a failure with the listed `SamlError` variant:

| Step | Check | Rejection |
|---|---|---|
| 1 | `StatusCode` is `urn:oasis:names:tc:SAML:2.0:status:Success` | `ProviderRefused` |
| 2 | Exactly one assertion | `Parse` for none, `Signature` for more than one |
| 3 | If the Response carries a `Destination`, it equals the SP ACS URL | `DestinationMismatch` |
| 4 | The assertion's own `Issuer` equals the registered IdP entity ID; a matching Response-level `Issuer` does not substitute for it | `IssuerMismatch` |
| 5 | Audience (see "The assertion's audience restriction names this SP") | `AudienceMismatch` |
| 6 | Validity window | `Expired` |
| 7 | `<Response>`-level `InResponseTo` | `InvalidAuthnRequest` |
| 8 | Bearer `<SubjectConfirmationData>` | as that requirement lists |

#### Scenario: Non-success status
- **WHEN** a signed Response carries a `StatusCode` other than `Success`
- **THEN** the SP rejects it with `ProviderRefused`

#### Scenario: Wrong `Destination`
- **WHEN** a signed Response names a `Destination` other than the SP's ACS URL
- **THEN** the SP rejects it with `DestinationMismatch`

#### Scenario: Wrong issuer
- **WHEN** a signed Response and its assertion both name an issuer other than the registered IdP entity ID
- **THEN** the SP rejects it with `IssuerMismatch`

#### Scenario: The assertion's own issuer must match
- **WHEN** a signed Response names the registered IdP as its `Issuer`, but its assertion's own `Issuer` names another entity
- **THEN** the SP rejects it with `IssuerMismatch`, and creates no session
