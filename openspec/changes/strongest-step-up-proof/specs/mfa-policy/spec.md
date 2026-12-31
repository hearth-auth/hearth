## ADDED Requirements

### Requirement: A change of sign-in methods needs the strongest proof the user has
Hearth SHALL ask for a proof before a signed-in user adds or removes a passkey, turns TOTP on, or unlinks an outside sign-in. The proof SHALL be a TOTP code, or a passkey assertion with user verification, if the user holds TOTP or a passkey. Otherwise it SHALL be the password, if the user has one. A user who has none of them SHALL have signed in within the last 5 minutes. A sign-in within the last 5 minutes that proved TOTP, a recovery code or a passkey SHALL also count. A passkey sign-in without user verification SHALL count only if the user holds no TOTP.

The session of an app or a device SHALL be as old as the sign-in that approved it. A session without a known sign-in time, or with one in the future, SHALL count as old; a difference of up to 60 seconds between clocks is allowed.

TOTP and passkeys SHALL count as held also when the realm no longer offers them. A passkey that the realm no longer offers as a second factor SHALL be accepted without user verification within 5 minutes after a password sign-in. A refusal SHALL name only a proof that the user can give.

#### Scenario: Password of a user who holds TOTP
- **WHEN** a user who holds TOTP starts a passkey registration with the correct password
- **THEN** the answer is `403 step_up_required`

#### Scenario: Passkey without user verification
- **WHEN** a user who signed in an hour ago confirms the change with a passkey that did not verify the user
- **THEN** the change is refused

#### Scenario: Old session of a user without a credential
- **WHEN** a user who signs in only through an external provider, and did so an hour ago, starts a passkey registration
- **THEN** the change is refused and the answer says to sign in again

#### Scenario: New app token from an old sign-in
- **WHEN** a user who signed in two hours ago approves an app or a device, and the app starts a passkey registration with its new token and no proof
- **THEN** the answer is `403`

#### Scenario: New session of a user without a credential
- **WHEN** the same user signed in a minute ago
- **THEN** the page asks for no password or code, and the registration starts

#### Scenario: Withdrawn TOTP
- **WHEN** a user holds TOTP, the realm offers only passkeys, and the user starts a passkey registration with the correct password
- **THEN** the change is refused, and a current TOTP code starts it

### Requirement: A set-up from an open session needs a fresh sign-in
An app or a device approval can lead a signed-in user to a set-up page or to another required action that changes sign-in methods. Hearth SHALL start it only if the user signed in within the last 5 minutes and that sign-in proved the TOTP or passkey that the user holds and the realm offers. Otherwise the user SHALL sign in again first, and then come back to the app request or the device page. A signed or a pushed request can be read only once, so it SHALL come back with the values that Hearth read from it, a DPoP key binding included. A TOTP or passkey that the realm no longer offers SHALL be proved inside the set-up, as at sign-in.

#### Scenario: App that requires MFA, old session
- **WHEN** a user who signed in with a password two hours ago opens an app that requires MFA, and has no second factor
- **THEN** Hearth sends the user to sign in, and after it to the set-up page

#### Scenario: Pushed request with a DPoP key, old session
- **WHEN** that app pushed the request with `dpop_jkt`
- **THEN** after the sign-in and the set-up the app gets a code that only this key can redeem

#### Scenario: Device approval, old session
- **WHEN** the same user approves a device for that app
- **THEN** Hearth sends the user to sign in, and after it to the device page

### Requirement: A started TOTP set-up belongs to one session
Hearth SHALL show the secret and the recovery codes of a TOTP set-up that is not finished only to the session that started it. The account page SHALL finish it only in that session.

#### Scenario: Recovery codes from another session
- **WHEN** another session of the same user asks for the recovery codes of the set-up
- **THEN** the answer is 404

### Requirement: A password change asks for the second factor
The account page SHALL ask for the current password on a password change, and for TOTP or a passkey also if the user holds one and the sign-in is older than 5 minutes or did not prove it. A password reset by mail SHALL keep its own rule.

#### Scenario: Password change of a TOTP holder
- **WHEN** a TOTP holder with an old session sends the correct current password without a code
- **THEN** the password stays

### Requirement: The last way to sign in stays
A user SHALL NOT remove the last way to sign in to their own account. The ways are the password, a discoverable passkey and an outside sign-in, each if the realm allows it. The check and the removal SHALL be one conditional write. An administrator can still remove every method.

#### Scenario: Only passkey
- **WHEN** a user without a password or an outside sign-in removes their only passkey
- **THEN** the passkey stays, and the answer says to add another way to sign in first

#### Scenario: Two removals at once
- **WHEN** a user with two passkeys and nothing else removes both at the same time
- **THEN** one passkey stays

### Requirement: The user learns about a change of sign-in methods
Hearth SHALL send a mail to the user when TOTP, a passkey or e-mail codes are added to the account, on every path that adds one, when the user changes the password on the account page, and when the user unlinks an outside sign-in. A mail that cannot be sent SHALL NOT undo the change; Hearth SHALL log the failure and record the audit event `sign_in_notice_failed`. The mail SHALL name the change and SHALL NOT contain a secret or a link.

#### Scenario: Passkey added
- **WHEN** a user registers a passkey
- **THEN** a mail to the user's address says that a passkey was added

#### Scenario: Mail server down
- **WHEN** the user changes the password and the mail server refuses the mail
- **THEN** the new password is in force, and the audit log holds `sign_in_notice_failed`
