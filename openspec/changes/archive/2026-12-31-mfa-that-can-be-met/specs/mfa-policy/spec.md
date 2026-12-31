## ADDED Requirements

### Requirement: MFA is required only where an allowed method can meet it
Hearth SHALL refuse a requirement that no method in the effective `mfa_methods` of the realm can meet, at the moment when it is set. `totp` and `webauthn` meet an MFA requirement; `email_otp` does not. Only `webauthn` meets `webauthn_required`. For `mfa_required`, `webauthn_required`, `mfa_required_roles` and the applications in `hearth.yaml`, `hearth config validate`, the start and the reload SHALL refuse the file. For an organization, and for an application outside `hearth.yaml`, the admin API and the console SHALL answer `400`. Each refusal SHALL name `mfa_methods`.

A requirement of an organization or application that is stored already SHALL stay when the realm allows fewer methods later. The start and a reload SHALL NOT refuse then, and SHALL log one warning per realm that names the first 20 of these organizations and of these applications and the number of the others.

#### Scenario: Passkeys required but not allowed
- **WHEN** `hearth.yaml` sets `webauthn_required: true` and `mfa_methods: [totp]` for a realm
- **THEN** `hearth config validate` and the start refuse the file and name both keys

#### Scenario: Organization in a realm with e-mail codes only
- **WHEN** an administrator switches `mfa_required` on for an organization of a realm that allows only `email_otp`
- **THEN** the admin API and the console answer `400`, and the organization does not change

#### Scenario: Shorter list later
- **WHEN** an organization requires MFA and `mfa_methods` of its realm changes to `[email_otp]`
- **THEN** the server reloads or starts, and logs a warning that names the realm and the organization
- **AND** other changes of that organization still succeed
