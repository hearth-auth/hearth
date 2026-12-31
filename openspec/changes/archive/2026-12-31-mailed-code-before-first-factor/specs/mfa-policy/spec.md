## ADDED Requirements

### Requirement: A mailed code comes before the first second factor
Hearth SHALL NOT let a person who proved only a password set up a TOTP authenticator or a passkey for an account that holds neither, before the person entered a code that Hearth mailed to the address of the account. This SHALL hold at sign-in, for a set-up that an application or a device approval asks for, on the account pages, and for the passkey API. The same code SHALL come before such a person changes the address of the account. The session of an application SHALL count as the browser session that approved it. A session whose way of signing in is not known SHALL count as a password sign-in. This SHALL hold also in a realm that does not offer e-mail codes as a second factor.

Hearth SHALL NOT ask for the code when the sign-in used a mailed link, an outside provider or a mailed code, when the same browser opened the verification link of the address during this sign-in (except when the sign-in went to an application and had no second factor to set up), when the server delivers no mail (no mail service, or `email.transport: log`), or when Hearth made up the address of the account.

A wrong code SHALL count for the lock of the second factor. The code SHALL work once, and entering it SHALL count for that sign-in or session only. A code that was sent only to confirm the address SHALL NOT switch on e-mail codes as a second factor. It SHALL NOT make a session newer, and SHALL NOT satisfy a policy that requires MFA.

#### Scenario: First sign-in with a password that an administrator set
- **WHEN** a user without a second factor signs in with a password in a realm that requires MFA, and the server delivers mail
- **THEN** Hearth asks for a mailed code first, and shows the set-up of the authenticator app only after the right code

#### Scenario: The set-up form is sent without the code
- **WHEN** the browser sends the set-up form or starts the passkey registration before the mailed code was entered
- **THEN** no factor is set up

#### Scenario: Server without mail
- **WHEN** the same user signs in and `email.transport` is `log`
- **THEN** Hearth shows the set-up at once

#### Scenario: E-mail codes are also set up
- **WHEN** the realm offers e-mail codes and the sign-in must set up both an e-mail code and an authenticator app
- **THEN** one mailed code is enough for both

#### Scenario: Account page
- **WHEN** a user who signed in with a password and holds no second factor opens the TOTP page or registers a passkey
- **THEN** Hearth asks for the mailed code once in this session, and asks for the password as before

#### Scenario: Passkey API
- **WHEN** an application starts a passkey registration with the right password for such a user
- **THEN** the answer is `403 step_up_required` and says to confirm the mailed code first
- **AND** after the person confirmed it in the browser, the same token starts the registration

#### Scenario: Offer of a passkey after a sign-in
- **WHEN** a user without a second factor signs in with a password, the server delivers mail, and the user chooses "Create a passkey" on the page that offers one
- **THEN** Hearth asks for the mailed code first and then shows the offer again
- **AND** the passkey needs no second password entry

#### Scenario: Change of the address
- **WHEN** a user who signed in with a password and holds no second factor asks on the account page to change the email address, and the server delivers mail
- **THEN** Hearth first asks for a code mailed to the current address, and sends nothing to the new address before that
