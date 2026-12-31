## ADDED Requirements

### Requirement: Refused returns from a provider are recorded
Every return from an outside sign-in provider that Hearth refuses SHALL write one audit event with the reason and the client's address, also when Hearth refuses it before it reads the provider's answer. For SAML the event SHALL be `saml_login_failed`, for other providers `login_failed` with the method `federation`. A refusal by the realm's network list SHALL be recorded as that refusal, without the method `federation`. A request that carries none of the fields of a provider's answer (no `state`, no `SAMLResponse`) SHALL write no event. A fault of the server itself SHALL NOT be recorded as a refusal of the provider's answer.

#### Scenario: A SAML answer arrives in another browser
- **WHEN** a SAML answer arrives without the cookie of the browser that began the sign-in, and no connector accepts it as a portal entry
- **THEN** the realm's audit log holds one `saml_login_failed` event with the reason `browser` and the client's address

#### Scenario: The user cancels at the provider
- **WHEN** a provider returns the user with the error `access_denied`
- **THEN** the realm's audit log holds one `login_failed` event with the method `federation` and the reason `denied`

#### Scenario: The provider refuses for another cause
- **WHEN** a provider returns the user with another error, such as `invalid_scope`
- **THEN** the realm's audit log holds one `login_failed` event with the method `federation` and the reason `provider_refused`

### Requirement: Records of provider sign-ins are limited per realm
A server SHALL record at most 600 begun provider sign-ins of a realm in 10 minutes, all providers together. The ones left out SHALL be counted, and the next recorded one SHALL hold their number in `not_recorded`. `saml_login_failed` events SHALL share the limit of failed sign-ins. The two limits SHALL be counted apart.

#### Scenario: A flood of begun sign-ins
- **WHEN** a realm has recorded 600 begun provider sign-ins in the current window
- **THEN** a further begun sign-in works and writes no event
- **AND** a failed sign-in is still recorded

### Requirement: A provider sign-in that the realm or the account forbids returns to the login page
A provider sign-in into a realm that is not active, or into a disabled account, SHALL be refused with a return to the login page. It SHALL NOT write a completed sign-in.

#### Scenario: The realm is suspended
- **WHEN** a provider confirms a user for a suspended realm
- **THEN** the browser returns to the login page with an error and gets no session
- **AND** the audit log holds a failed sign-in with the reason `realm_suspended` and no completed one
