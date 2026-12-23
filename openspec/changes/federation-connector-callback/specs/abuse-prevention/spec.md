## MODIFIED Requirements

### Requirement: A-29 Federation hardening
Federated login SHALL defend against IdP mix-up, unverified-email account takeover and SAML signature wrapping.

- **Issuer parameter (RFC 9207 §2).** When the authorization server includes an `iss` parameter on the callback, in the query or in a posted form, the server SHALL compare it with the connector's configured `issuer` before exchanging the code. A mismatch SHALL fail with `HEARTH_FEDERATION_IDP_MIXUP` (HTTP `400`). An absent `iss` SHALL be allowed.
- **One callback address per connector (RFC 9700 §4.4.2).** The `redirect_uri` sent upstream SHALL be `/ui/realms/{realm}/federation/callback/{provider key}`. The callback SHALL compare the provider key in its path with the connector that the stored state names, before exchanging the code. A mismatch SHALL fail with `HEARTH_FEDERATION_IDP_MIXUP`. There SHALL be no callback address without a provider key.
- **Audience pinning.** An upstream ID token SHALL be accepted only when its `aud` contains the connector's client ID.
- **Unverified email.** Email-based account linking, in both `LinkMode::Auto` and `LinkMode::Confirm`, SHALL happen only when the upstream asserts `email_verified = true` and a non-empty email. Otherwise the flow SHALL fall through to just-in-time provisioning of a new account, never to a link with an existing local account.
- **SAML signature wrapping.** The `<ds:Reference URI>` inside `<ds:SignedInfo>` SHALL equal `#<ID>` of the located element, and the SHA-256 digest of the exc-C14N canonicalized element SHALL equal `<ds:DigestValue>`. Any discrepancy SHALL fail with one signature error that does not reveal which check failed.
- **SAML parse cap on the signature path.** Locating the signed element SHALL enforce the same `MAX_SAML_XML_EVENTS` (10 000) cap as response parsing.

| `LinkMode` | `email_verified = true` | `email_verified = false` |
|------------|------------------------|--------------------------|
| `Disabled` | JIT only, no linking | JIT only, no linking |
| `Confirm` | Prompt the user to confirm | JIT only |
| `Auto` | Silent link | JIT only |

#### Scenario: IdP mix-up
- **WHEN** a callback carries an `iss` that differs from the connector's issuer
- **THEN** the login fails with `HEARTH_FEDERATION_IDP_MIXUP` and the code is not exchanged

#### Scenario: Unverified email matches a local account
- **WHEN** an upstream IdP asserts `email_verified: false` with the email of an existing local user, under `LinkMode::Auto`
- **THEN** a new account is provisioned and the existing account is not linked

#### Scenario: Wrong reference URI
- **WHEN** a SAML signature's reference URI names a different element than the one located
- **THEN** the response is rejected with a generic signature error

#### Scenario: An answer at another connector's address
- **WHEN** a callback arrives at the address of one connector with a `state` that was issued for another
- **THEN** the login fails, and the code is sent to no token endpoint
