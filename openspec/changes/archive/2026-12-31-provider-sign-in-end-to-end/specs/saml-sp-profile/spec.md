## MODIFIED Requirements

### Requirement: Just-in-time accounts from an unverified address wait for verification
A new user provisioned just-in-time from a verified address SHALL be `Active`, with its email recorded as verified. A new user provisioned from an unverified address SHALL be created `PendingVerification`, exactly as self-registration does. This covers every SAML login from a connector without `trust_asserted_email`, and every OIDC or Apple login whose `email_verified` is not `true`. For such an account, Hearth SHALL mail the address a verification link, answer the login with the "check your email" page, and issue no session until the link is used. The account then signs in through its federated link as usual. An account under a synthetic `…@fed.<idp>.local` address (no upstream email, or a verified one that is taken while links are switched off) names no mailbox, and SHALL be `Active` and unverified.

#### Scenario: First SAML login from an untrusted connector
- **WHEN** a new user signs in through a SAML connector without `trust_asserted_email`
- **THEN** the account is created `PendingVerification`, a verification link is mailed, and no session is issued

#### Scenario: Verification link used
- **WHEN** that user follows the verification link and signs in through the same SAML connector again
- **THEN** the login completes through the federated link and a session is issued

### Requirement: A SAML-asserted email is unverified unless the connector trusts it
SAML carries no `email_verified` signal, so the SP SHALL treat a SAML-asserted address as unverified by default. While it is unverified, the identity is not linkable by email: both `link_existing_accounts` modes, `confirm` and `auto`, SHALL be unreachable for SAML. A SAML login with the address of a user who already exists locally then gets the page that a free address gets, and no account is created or linked. A SAML connector MAY set `trust_asserted_email: true` (default `false`). With it `true`, the address the IdP asserts SHALL count as verified, and the realm's `link_existing_accounts` mode SHALL apply as it does for OIDC. An operator SHOULD turn it on only for an IdP that owns its users' mailboxes, because it lets that IdP claim any address in the realm. The key SHALL be ignored for non-SAML connectors, which carry the upstream's own `email_verified` claim.

```yaml
realms:
  corp:
    federation:
      providers:
        corp-okta:
          type: saml
          trust_asserted_email: true   # default: false
```

#### Scenario: Confirm-to-link needs a trusted address
- **WHEN** a SAML login asserts the address of an existing local user, and the realm's mode is `confirm`
- **THEN** the confirm-to-link step is reached only when the connector sets `trust_asserted_email: true`

#### Scenario: The YAML key reaches the connector
- **WHEN** `hearth.yaml` sets `trust_asserted_email: true` on a SAML provider and the configuration is reconciled
- **THEN** the realm's SAML IdP carries the setting

## ADDED Requirements

### Requirement: A transient name needs a mapped user ID
When the assertion's `NameID` has the transient format, the SP SHALL take the user ID from the attribute that `external_sub` maps to. Without such an attribute the SP SHALL refuse the sign-in.

#### Scenario: Nothing is mapped
- **WHEN** an assertion with a transient `NameID` arrives and `external_sub` is not mapped, or the mapped attribute is missing
- **THEN** the sign-in is refused and no account is created

#### Scenario: A stable attribute is mapped
- **WHEN** `external_sub` maps to an attribute of the assertion
- **THEN** the user is known by that attribute's value

### Requirement: The provider's session end limits the session
When a signed assertion carries `SessionNotOnOrAfter`, the session SHALL end at that time or earlier, also when it is refreshed and when a second factor came in between. With several values the earliest SHALL count. A value in the past, or one that is not a date and time, SHALL refuse the sign-in.

#### Scenario: The time is reached
- **WHEN** the time in `SessionNotOnOrAfter` is reached
- **THEN** the session is over

### Requirement: Certificate dates give a warning
The SP SHALL trust the configured key also after its certificate expired. From 30 days before that date it SHALL log a warning that names the connector and the date, when the configuration is read and at each accepted sign-in.

#### Scenario: The certificate has expired
- **WHEN** a provider signs with the configured key and its certificate has expired
- **THEN** the sign-in is accepted and a warning is logged
