## ADDED Requirements

### Requirement: A required-action page does only the step that the flow asks for
Hearth SHALL start or finish a step of the required-action flow only while that step is pending in the flow. A request for another step SHALL be redirected to the step that is next, and SHALL change nothing.

#### Scenario: Step that is not pending
- **WHEN** a browser in a flow that asks only for `VERIFY_EMAIL` opens the page to set up an authenticator app
- **THEN** Hearth redirects to `VERIFY_EMAIL`, and no set-up is started

### Requirement: Wrong codes at the set-up of e-mail codes count
A wrong code at the set-up of e-mail codes SHALL count as a failed second factor of the user. While the second factor is locked, Hearth SHALL answer `429` and SHALL NOT turn e-mail codes on.

#### Scenario: Several mails
- **WHEN** a user types five wrong codes, spread over two mails
- **THEN** the next code is refused, also when it is correct

### Requirement: The user learns of a removed sign-in method
Hearth SHALL mail the user when an authenticator app or a passkey is removed from the account, and when the password is changed as a required action.

#### Scenario: Passkey removed
- **WHEN** a passkey is removed on the account page or through the API
- **THEN** the user gets a mail that says so

### Requirement: A withdrawn authenticator app can be removed
A user SHALL be able to remove an authenticator app with a code from it, also when the realm no longer offers authenticator apps.

#### Scenario: Realm that changed to passkeys
- **WHEN** a realm takes `totp` out of `mfa_methods`, and a user types a correct code to remove the app
- **THEN** the app is removed

### Requirement: A recovery code stands in for a lost authenticator app
On the account page, a recovery code SHALL confirm the removal of the authenticator app and the replacement of the recovery codes, as a code from the app does. The code SHALL be used up. Hearth SHALL name the recovery code as the proof in the audit event and in a mail to the user. New recovery codes SHALL replace all old ones. Entering a recovery code SHALL NOT confirm any other change of sign-in methods.

#### Scenario: Lost phone
- **WHEN** a signed-in user removes the authenticator app with an unused recovery code
- **THEN** the app is removed, the mail and the audit event name the recovery code, and that code cannot be used again

#### Scenario: Realm that requires a second factor
- **WHEN** the realm requires a second factor and the user holds no other
- **THEN** the removal leads straight to the set-up of a new one
