## ADDED Requirements

### Requirement: A required-action page does only the step that the flow asks for
Hearth SHALL start or finish a step of the required-action flow only while that step is pending in the flow. A page request for another step SHALL be redirected to the step that is next, a JSON request for another step SHALL answer `409`, and both SHALL change nothing.

#### Scenario: Step that is not pending
- **WHEN** a browser in a flow that asks only for `VERIFY_EMAIL` opens the page to set up an authenticator app
- **THEN** Hearth redirects to `VERIFY_EMAIL`, and no set-up is started

#### Scenario: Mail for a step that is not pending
- **WHEN** a browser in a flow that does not ask for `VERIFY_EMAIL` asks for the verification mail again
- **THEN** Hearth sends no mail and redirects to the step that is next

### Requirement: Wrong e-mail codes count before they are checked
At sign-in and at the set-up of e-mail codes, Hearth SHALL count an attempt before it checks the code, SHALL count a wrong code as a failed second factor of the user, and SHALL give the attempts back after a correct one. While the second factor is locked, Hearth SHALL answer `429` and SHALL NOT turn e-mail codes on.

#### Scenario: Several mails
- **WHEN** a user types five wrong codes, spread over two mails
- **THEN** the next code is refused, also when it is correct

#### Scenario: Codes sent at the same moment
- **WHEN** 30 wrong codes for one user arrive at the same moment
- **THEN** at most five are checked, and the others receive `429`

### Requirement: The user learns of a removed sign-in method
Hearth SHALL mail the user when an authenticator app or a passkey is removed from the account, and when the password is changed as a required action.

#### Scenario: Passkey removed
- **WHEN** a passkey is removed on the account page, through the API or by an administrator in the console
- **THEN** the user gets a mail that says so

### Requirement: A withdrawn authenticator app can be removed
A user SHALL be able to remove an authenticator app with a code from it, also when the realm no longer offers authenticator apps, unless a second factor is required and the user holds no allowed passkey. In that case Hearth SHALL refuse the removal and SHALL NOT use the code up.

#### Scenario: Realm that changed to passkeys
- **WHEN** a realm takes `totp` out of `mfa_methods`, and a user for whom no second factor is required, or who holds an allowed passkey, types a correct code to remove the app
- **THEN** the app is removed

#### Scenario: The app is the only required second factor
- **WHEN** a realm that requires a second factor takes `totp` out of `mfa_methods`, and a user without a passkey types a correct code to remove the app
- **THEN** the removal is refused, and the app and the code stay valid

### Requirement: A recovery code stands in for a lost authenticator app
On the account page, a recovery code SHALL confirm the removal of the authenticator app and the replacement of the recovery codes, as a code from the app does. The code SHALL be used up. Hearth SHALL name the recovery code as the proof in the audit event and in a mail to the user. New recovery codes SHALL replace all old ones. Entering a recovery code SHALL NOT confirm any other change of sign-in methods.

#### Scenario: Lost phone
- **WHEN** a signed-in user, for whom no second factor is required, removes the authenticator app with an unused recovery code
- **THEN** the app is removed, the mail and the audit event name the recovery code, and that code cannot be used again

### Requirement: A required authenticator app stays until the new one works
Where a second factor is required and the user holds no allowed passkey, removing the authenticator app on the account page SHALL start its replacement. The old app and the unused recovery codes SHALL stay valid until a code of the new app is confirmed. The confirmation SHALL replace the app and all recovery codes in one write, end every older session of the user, and mail the user. Only the browser that confirmed a code of the old app or a recovery code SHALL see or confirm the new app, and until then that browser SHALL reach only the set-up. Where the realm does not allow a new authenticator app, Hearth SHALL refuse the removal and SHALL NOT use the code up.

#### Scenario: Set-up left half way
- **WHEN** a user starts the replacement with a recovery code and closes the browser
- **THEN** the next sign-in asks for the old app or another recovery code, and the password alone opens no set-up

#### Scenario: Realm stops offering authenticator apps
- **WHEN** a replacement waits, the realm changes to passkeys only, and the user signs in with a recovery code
- **THEN** the set-up offers a passkey, not the waiting app
- **AND** when the realm offers apps again, the browser that started the replacement can still finish it

#### Scenario: New app confirmed
- **WHEN** the user types a correct code of the new app
- **THEN** codes of the old app and the old recovery codes are refused, and every older session is over

#### Scenario: Two uses at the same moment
- **WHEN** two requests use the same recovery code at the same moment
- **THEN** exactly one of them succeeds
