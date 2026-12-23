## ADDED Requirements

### Requirement: A change of sign-in methods needs the strongest proof the user has
Hearth SHALL ask for a proof before a signed-in user adds or removes a passkey, or turns TOTP on. The proof SHALL be a TOTP code, or a passkey assertion with user verification, if the user holds TOTP or a passkey. Otherwise it SHALL be the password, if the user has one. A user who has none of them SHALL have signed in within the last 5 minutes. A sign-in within the last 5 minutes that proved TOTP, a recovery code or a passkey SHALL also count.

#### Scenario: Password of a user who holds TOTP
- **WHEN** a user who holds TOTP starts a passkey registration with the correct password
- **THEN** the answer is `403 step_up_required`

#### Scenario: Passkey without user verification
- **WHEN** a user who signed in an hour ago confirms the change with a passkey that did not verify the user
- **THEN** the change is refused

#### Scenario: Old session of a user without a credential
- **WHEN** a user who signs in only through an external provider, and did so an hour ago, starts a passkey registration
- **THEN** the change is refused and the answer says to sign in again

#### Scenario: New session of a user without a credential
- **WHEN** the same user signed in a minute ago
- **THEN** the page asks for no password or code, and the registration starts

### Requirement: The user learns about a new sign-in method
Hearth SHALL send a mail to the user when TOTP, a passkey or e-mail codes are added to the account, on every path that adds one. A mail that cannot be sent SHALL NOT undo the change. The mail SHALL name the kind of method and SHALL NOT contain a secret or a link.

#### Scenario: Passkey added
- **WHEN** a user registers a passkey
- **THEN** a mail to the user's address says that a passkey was added
