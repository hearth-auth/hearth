## ADDED Requirements

### Requirement: A new factor comes with the offer to sign out other devices
After a user added an authenticator app or a passkey on the account page, and other sessions of the user are open, the account page SHALL offer to end these sessions. The offer SHALL NOT end the session that the user is in, and Hearth SHALL NOT end a session unless the user accepts the offer. A set-up during a sign-in SHALL NOT show the offer.

#### Scenario: Another device is signed in
- **WHEN** a user with two open sessions turns on an authenticator app on the account page
- **THEN** the next page offers to sign out the other devices
- **AND** accepting it ends the other session and keeps this one

#### Scenario: No other device
- **WHEN** a user with one open session registers a passkey on the account page
- **THEN** the page shows no offer

### Requirement: An administrator can turn off e-mail codes for one user
The admin console SHALL let an administrator who may change a user turn off e-mail codes for that user. From then on, Hearth SHALL NOT ask this user for an e-mail code as a second factor, and SHALL NOT assign `ENROLL_EMAIL_OTP` on its own. Other users of the realm SHALL be unaffected. The change SHALL write an `mfa_disabled` event with the administrator as the actor and `method` set to `email_code`, and the user SHALL get a mail about it. Only an administrator who assigns the action `ENROLL_EMAIL_OTP` SHALL bring the codes back; a sign-in that is under way SHALL NOT. A backup SHALL keep the switch.

This SHALL NOT change what a policy that requires MFA asks for, nor the mailed code that confirms the address before the first second factor.

#### Scenario: The mailbox is gone
- **WHEN** an administrator turns off e-mail codes for a user of a realm that offers them, and the user signs in with the password
- **THEN** Hearth asks neither for a code nor for the set-up of codes

#### Scenario: Codes again
- **WHEN** an administrator assigns `ENROLL_EMAIL_OTP` to that user
- **THEN** the next sign-in sets up e-mail codes
