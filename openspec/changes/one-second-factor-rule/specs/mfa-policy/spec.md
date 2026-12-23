## ADDED Requirements

### Requirement: One rule gives the next step of a sign-in
The sign-in pages, the session gate, the authorization endpoint and device approval SHALL use one rule to find the factor that a sign-in still owes. The rule SHALL never ask for a factor and then refuse the session after that factor is proved.

The rule SHALL give the answers of this table. "Optional" and "required" are the MFA requirement of the user.

| First step | Factors held and offered | Optional | Required |
|---|---|---|---|
| Password or external sign-in | none | sign in | set up TOTP or a passkey |
| Password or external sign-in | e-mail code | e-mail code | e-mail code, then set up TOTP or a passkey |
| Password or external sign-in | passkey, with or without e-mail code | passkey | passkey |
| Password or external sign-in | TOTP, with or without others | TOTP or recovery code | TOTP or recovery code |
| Magic link | none, or e-mail code | sign in | set up TOTP or a passkey |
| Magic link | TOTP | TOTP or recovery code | TOTP or recovery code |
| Magic link | passkey | passkey | passkey |
| Passkey with PIN or biometric | any | sign in | sign in |
| Passkey without PIN or biometric | no other factor | sign in | use the PIN or biometric |
| Passkey without PIN or biometric | TOTP | TOTP or recovery code | TOTP or recovery code |
| Passkey without PIN or biometric | e-mail code | e-mail code | use the PIN or biometric |

`webauthn_required` asks for a passkey with PIN or biometric in every row. `passkey_requires_mfa` adds TOTP or an e-mail code after a passkey, when the user holds one.

#### Scenario: Passkey before e-mail code
- **WHEN** a user who holds a passkey and e-mail codes signs in with a password
- **THEN** Hearth asks for the passkey, not for an e-mail code

#### Scenario: One mailbox is one factor
- **WHEN** a user who has e-mail codes turned on follows a magic link in a realm where MFA is optional
- **THEN** the sign-in completes without an e-mail code, and the session records no second factor

### Requirement: A withdrawn method does not count
A factor whose method is absent from the realm's `mfa_methods` SHALL NOT count as held and SHALL NOT be asked for before an offered factor. If TOTP is withdrawn and the user holds no other offered factor that the sign-in can use, a TOTP code or recovery code SHALL be accepted only to start the set-up of an offered method. It SHALL NOT open a session. If the realm offers no method that the user can set up, the page SHALL say so. The set-up of TOTP or a passkey SHALL NOT be offered while the user holds a withdrawn TOTP or passkey that the sign-in has not proved.

#### Scenario: Another offered factor is held
- **WHEN** a realm withdraws TOTP and a user holds TOTP and an offered passkey
- **THEN** a password sign-in asks for the passkey

#### Scenario: TOTP was the only factor
- **WHEN** a realm offers only passkeys and a user who holds only TOTP signs in with a password and a valid TOTP code
- **THEN** Hearth opens no session and shows the set-up of a passkey

#### Scenario: A withdrawn factor is asked for before set-up
- **WHEN** Hearth would offer the set-up of TOTP or a passkey to a user who holds a TOTP or a passkey that the realm withdrew and that this sign-in has not proved
- **THEN** it first asks for the withdrawn factor once, and offers the set-up only after the user has proved it

#### Scenario: Withdrawn TOTP beside e-mail codes at an application that requires MFA
- **WHEN** a user who holds e-mail codes and a withdrawn TOTP signs in without the TOTP and opens an application that requires MFA
- **THEN** Hearth asks for a TOTP code or recovery code before it shows the set-up page

#### Scenario: A withdrawn passkey in a realm that requires MFA
- **WHEN** a realm that requires MFA offers only TOTP and a user who holds only a passkey signs in with a password
- **THEN** Hearth asks for the passkey, opens no session with it, and then shows the set-up of TOTP

#### Scenario: The withdrawn factor cannot be used any more
- **WHEN** Hearth asks for a withdrawn factor
- **THEN** the page says that an administrator can reset the second factors of the user

#### Scenario: Pending set-up of a method that is not offered
- **WHEN** a user has a pending `ENROLL_EMAIL_OTP` action in a realm that does not offer `email_otp`
- **THEN** the action is cleared with an audit event and the sign-in goes on

### Requirement: A user without a qualifying factor is offered set-up
When an application or a device approval requires MFA and the user holds no factor that can satisfy it, Hearth SHALL offer the set-up of an offered method and SHALL NOT end the session first. The new factor SHALL count for the request that asked for it, in the `amr` claim and in the browser session.

#### Scenario: E-mail code user at an application that requires MFA
- **WHEN** a user signed in with a password and an e-mail code opens an application that requires MFA
- **THEN** Hearth shows the set-up of TOTP or a passkey, and after it the application gets a code whose `amr` names the new factor

#### Scenario: Device approval
- **WHEN** a user with no second factor approves a device for an application that requires MFA
- **THEN** Hearth shows the set-up first, and the device gets no token until the user has proved the new factor and approved again

#### Scenario: The realm makes passkeys mandatory during a sign-in
- **WHEN** a realm turns on `webauthn_required` after a user who holds a passkey gave the password and before the TOTP code
- **THEN** a valid TOTP code leads to the passkey step
