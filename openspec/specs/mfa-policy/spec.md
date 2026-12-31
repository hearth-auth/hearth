# mfa-policy Specification

## Purpose
When a sign-in needs a second factor, which factors count, and how an organization or a realm changes that rule.

## Requirements

### Requirement: MFA is required by default
A realm SHALL require MFA when neither the realm nor the global `auth.mfa_required` setting is present.

#### Scenario: Realm with no MFA setting
- **WHEN** a realm is declared with no `auth.mfa_required`, and the global `auth.mfa_required` is absent
- **THEN** a password sign-in to that realm does not complete until the user proves a qualifying second factor

#### Scenario: Dev mode uses the production default
- **WHEN** the server runs with `serve --dev` and the dev realm has no `auth.mfa_required`
- **THEN** the dev realm requires MFA, and the bootstrap admin must enrol a passkey or TOTP before the sign-in completes

#### Scenario: Explicit opt-out is honoured
- **WHEN** a realm sets `auth.mfa_required: false`
- **THEN** a password sign-in to that realm completes without a second factor

### Requirement: One resolver decides the MFA requirement
Every code path that decides whether MFA is required SHALL use one resolver. The resolver SHALL combine realm, organization, client and role requirements with logical OR.

#### Scenario: Every entry point agrees
- **WHEN** a realm requires MFA and a user has proved only a password
- **THEN** the browser login, the authorization endpoint, the token endpoint (all grants that authenticate a user), and device approval each refuse to complete

#### Scenario: CI rejects a direct read
- **WHEN** a change adds a direct read of `mfa_required` outside the resolver
- **THEN** the CI lint fails and names the file and line

### Requirement: Only strong factors satisfy MFA
An MFA requirement SHALL be satisfied only by a WebAuthn credential (passkey or security key), a TOTP code, or a recovery code. Email OTP and magic links SHALL NOT satisfy it.

#### Scenario: Passkey alone satisfies MFA
- **WHEN** a user signs in with a passkey to a realm that requires MFA
- **THEN** the sign-in completes with no further factor

#### Scenario: Email OTP does not satisfy MFA
- **WHEN** a user proves a password and an email OTP in a realm that requires MFA
- **THEN** the sign-in does not complete, and the user is asked for a passkey, TOTP code or recovery code

#### Scenario: Magic link does not satisfy MFA
- **WHEN** a user signs in with a magic link in a realm that requires MFA
- **THEN** the sign-in does not complete until the user proves a qualifying factor

### Requirement: An organization can tighten the MFA requirement
An organization SHALL have an `mfa_required` setting, default `false`. When it is `true`, its members SHALL need MFA even if their realm does not require it. An organization setting SHALL NOT remove a realm requirement.

#### Scenario: Org requires MFA in an optional realm
- **WHEN** a realm sets `auth.mfa_required: false` and an organization in it sets `mfa_required: true`
- **THEN** a member of that organization needs a qualifying factor to sign in, and a non-member does not

#### Scenario: Org cannot loosen the realm
- **WHEN** a realm requires MFA and an organization sets `mfa_required: false`
- **THEN** a member of that organization still needs a qualifying factor

### Requirement: Turning MFA off is loud and audited
When a realm's effective MFA requirement is off, the server SHALL warn at startup, and the admin console SHALL show a warning on that realm. Every change of the effective value SHALL write an audit event.

#### Scenario: Startup warning
- **WHEN** the server starts with a realm whose effective MFA requirement is off
- **THEN** the log contains a `WARN` line that names the realm and says MFA is disabled

#### Scenario: Console warning
- **WHEN** an admin opens that realm in the admin console
- **THEN** the page shows a persistent warning that MFA is disabled for the realm, with the setting that controls it

#### Scenario: Audit on change
- **WHEN** reconcile or an admin action changes a realm's or organization's effective MFA requirement
- **THEN** the audit log records the actor, the realm or organization, and the old and new values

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

### Requirement: The passkey API applies the sign-in rules
`POST /webauthn/auth/complete` SHALL answer `200` only for an active user in an active realm that allows sign-in with a passkey. Otherwise the answer SHALL NOT name the user.

#### Scenario: Disabled user
- **WHEN** a disabled user completes the ceremony with a valid passkey
- **THEN** the response is `401` without a `user_id`, and the audit log holds a `login_failed` event

#### Scenario: Suspended realm
- **WHEN** a user of a suspended realm completes the ceremony
- **THEN** the response is `403`

#### Scenario: Passkey sign-in is not allowed
- **WHEN** `allowed_auth_methods` of the realm leaves out `passkey`
- **THEN** the response is `403`

### Requirement: Hearth offers only passkey algorithms that it can check
The account page and the set-up page SHALL offer the browser ES256 and EdDSA, in this order, and no other algorithm.

#### Scenario: Ed25519 passkey
- **WHEN** a device creates an Ed25519 passkey on the account page
- **THEN** the registration succeeds, and the passkey signs the user in

### Requirement: A mailed sign-in code works for as long as the mail says
Hearth SHALL accept a correct, unused code from a sign-in mail in the browser that started the sign-in until the time that the mail states. The time SHALL come from `email_code.ttl` of the realm. A new mail SHALL start the time again.

#### Scenario: Code typed late
- **WHEN** a user types the code 9 minutes after a mail that states 10 minutes
- **THEN** the sign-in continues

#### Scenario: Code typed too late
- **WHEN** a user types the code after the time that the mail states
- **THEN** Hearth refuses it

### Requirement: Linking a provider needs the strongest proof the user has
Hearth SHALL treat the link of an external identity to an existing account as a change of sign-in methods, and SHALL ask for the same proof. A user who is not signed in and holds TOTP or a passkey SHALL be sent to sign in; the password alone SHALL NOT link. A user who is not signed in and holds only a password SHALL enter it. A user who signed in after the link was offered SHALL give the proof that the account page asks for. A refused proof of a signed-in user SHALL NOT use up the offer, and too many wrong codes SHALL lock as they do on the account page.

An account without a password, TOTP or a passkey SHALL still be linked through its address.

#### Scenario: Password of a user who holds TOTP
- **WHEN** a user who holds TOTP and is not signed in sends the correct password on the confirm page
- **THEN** no link is made, and the page offers a sign-in

#### Scenario: Sign-in with the second factor
- **WHEN** the same user signs in with password and TOTP and confirms within five minutes
- **THEN** the link is made without another question

#### Scenario: Withdrawn TOTP
- **WHEN** the realm no longer offers TOTP, and a user who holds it is signed in without having proved it
- **THEN** the confirm page asks for a TOTP code

#### Scenario: Mailed sign-in to an account with a password
- **WHEN** a user whose only other method is a password signs in through a mailed link
- **THEN** the confirm page asks for the password

### Requirement: Wrong second-factor codes lock the second factor
After five wrong second-factor codes of a user in a row, Hearth SHALL refuse every further code, also a correct one, for five minutes from the last guess. When the lock ends, one more wrong code SHALL lock it again. A correct code SHALL set the count to zero. A count below five SHALL be forgotten one day after the last wrong code.

#### Scenario: Wrong codes on several nodes
- **WHEN** a user types five wrong codes, spread over the three nodes of a cluster
- **THEN** each node refuses the next code, also when it is correct, and names the same time until the lock ends

#### Scenario: Two guesses at the same moment
- **WHEN** four wrong codes are counted and two nodes receive one more code each at the same moment
- **THEN** one of the two codes is checked, and the other is refused

#### Scenario: The lock ends
- **WHEN** five minutes have passed since the last guess and the user types a correct code
- **THEN** Hearth accepts it and starts the count at zero

### Requirement: The user learns about a linked provider
Hearth SHALL send a mail to the user when an external identity is linked to an existing account, on every path that links one. The mail SHALL go to the address that Hearth holds, SHALL say that an outside sign-in was added, and SHALL NOT contain a secret or a link. A mail that cannot be sent SHALL NOT undo the link; Hearth SHALL log the failure and record the audit event `sign_in_notice_failed`.

#### Scenario: Linked without asking
- **WHEN** a realm links verified addresses automatically and a user signs in through a provider for the first time
- **THEN** the user gets one mail that an outside sign-in was added, and none at the next sign-in

#### Scenario: Linked on the confirm page
- **WHEN** a user confirms the link with the password, through the mailed link or while signed in
- **THEN** the user gets the mail

#### Scenario: Mail server down
- **WHEN** a link is made and the mail server refuses the mail
- **THEN** the link stays, and the audit log holds `sign_in_notice_failed`

### Requirement: No mail about a link where nobody held the account before
Hearth SHALL NOT send this mail for an account that the same sign-in created, or for an account that still waits for its first address verification.

#### Scenario: New account
- **WHEN** a sign-in through a provider creates the account
- **THEN** no mail says that an outside sign-in was added

#### Scenario: Registered, never verified
- **WHEN** the owner of an address signs in through a provider and an account with that address still waits for its first verification
- **THEN** the only mail is the one that verifies the address

### Requirement: A role can require MFA
Hearth SHALL require MFA of a user who holds a role that `realms.<name>.auth.mfa_required_roles` names. It SHALL count every way to hold the role: a direct assignment, an assignment to a group or to a group that holds the group, a role whose parent it is, and an assignment or an additional role in one of the user's organizations. A failed lookup of the roles SHALL fail the sign-in.

#### Scenario: The role comes from a group
- **WHEN** the realm lists `admins`, and a group of the user holds `admins`
- **THEN** the user must use MFA

#### Scenario: The role counts in one organization only
- **WHEN** the realm lists `admins`, and the user holds `admins` in one organization
- **THEN** the user must use MFA for each sign-in to the realm

### Requirement: A new MFA requirement holds for tokens at once
When the token endpoint redeems an authorization code, a refresh token or a device code, or exchanges a token of a user, it SHALL compare the proof of the sign-in behind it with the MFA requirement in force for the user and the application, and with `webauthn_required`. In a token exchange, the requirement of the application that the token was issued to and that of the client that gets the new token SHALL both hold. If the proof does not satisfy them, it SHALL answer `400` with `invalid_grant` and issue nothing. `POST /authorize` with a bearer token SHALL make the same comparison, and SHALL answer `403` when the proof does not satisfy them. The refusal SHALL NOT use up a refresh token or a device code, and SHALL NOT end the session. An access token that is already issued stays valid until it expires.

#### Scenario: The realm starts to require MFA
- **WHEN** a user signed in to an app without a second factor, and the realm then turns `mfa_required` on
- **THEN** the next refresh of the app is refused with `invalid_grant`

#### Scenario: The user had proved a factor
- **WHEN** a user signed in with a passkey, a TOTP code or a recovery code, and the realm then turns `mfa_required` on
- **THEN** the app refreshes its tokens as before

#### Scenario: One application starts to require MFA
- **WHEN** an application gets `mfa_required: true` and a user of it signed in without a second factor
- **THEN** the grants of that application are refused, and those of the user's other applications are not

#### Scenario: A stricter application exchanges a token
- **WHEN** an application with `mfa_required: true` exchanges the token of another application, whose user signed in without a second factor
- **THEN** the exchange is refused with `invalid_grant`

#### Scenario: A token without a user
- **WHEN** a client exchanges a token that it got for itself in a realm that requires MFA
- **THEN** the MFA requirement does not refuse it

### Requirement: A required-action page does only the step that the flow asks for
Hearth SHALL start or finish a step of the required-action flow only while that step is pending in the flow. A page request for another step SHALL be redirected to the step that is next, a JSON request for another step SHALL answer `409`, and both SHALL change nothing. Before the flow opens a session, Hearth SHALL read the stored actions of the user again. An action that an administrator added in the meantime SHALL come first.

#### Scenario: Step that is not pending
- **WHEN** a browser in a flow that asks only for `VERIFY_EMAIL` opens the page to set up an authenticator app
- **THEN** Hearth redirects to `VERIFY_EMAIL`, and no set-up is started

#### Scenario: Mail for a step that is not pending
- **WHEN** a browser in a flow that does not ask for `VERIFY_EMAIL` asks for the verification mail again
- **THEN** Hearth sends no mail and redirects to the step that is next

#### Scenario: One more action during the last step
- **WHEN** an administrator adds `VERIFY_EMAIL` to a user who is just setting a new password in the flow, and the user finishes that step
- **THEN** Hearth asks for `VERIFY_EMAIL`, and there is no session yet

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

### Requirement: A removed second factor stays removed
Using or renaming a passkey, checking a TOTP or recovery code, and making new recovery codes SHALL change only the factor record that was read. If the factor was removed in the meantime, the request SHALL fail and SHALL NOT store the factor again. An enrolment SHALL NOT replace a TOTP factor that was confirmed in the meantime.

#### Scenario: A passkey is removed during a sign-in
- **WHEN** a passkey is removed after a sign-in with it has started and before the sign-in is stored
- **THEN** the sign-in is refused and the passkey stays removed

#### Scenario: TOTP is turned off during a code check
- **WHEN** TOTP is turned off while a correct TOTP or recovery code is being checked
- **THEN** the check fails and TOTP stays off

### Requirement: A discoverable passkey ID has one owner in a realm
A registration SHALL be refused when its credential ID is already registered as a discoverable passkey in the realm, or already belongs to the same user. Removing a passkey or its user SHALL keep an index entry that belongs to another user.

#### Scenario: A credential ID that is already registered
- **WHEN** a user registers a credential ID that another user registered as a discoverable passkey
- **THEN** the registration is refused and the first user can still sign in with the passkey

#### Scenario: The second registration does not report a discoverable passkey
- **WHEN** a user registers a credential ID that another user registered as a discoverable passkey, and the browser does not report the new one as discoverable
- **THEN** the registration is refused

### Requirement: The limit on mailed sign-in codes counts simultaneous requests
Hearth SHALL mail at most five sign-in codes to one address in one resend window, also when the requests arrive at the same moment.

#### Scenario: Two requests for the last code
- **WHEN** four codes were sent and two requests arrive at the same moment
- **THEN** one code is sent and the other request is refused as rate limited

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

### Requirement: The person chooses between an authenticator app and a passkey
After a first factor that is not a passkey, a person who holds an authenticator app and a passkey that the realm allows SHALL be able to use either. In the table of "One rule gives the next step of a sign-in", a row that asks for TOTP SHALL also accept the passkey of a person who holds one, except after a passkey sign-in. At a first set-up, a realm that offers both SHALL offer both. In a realm that sets `webauthn_required`, the set-up SHALL offer only the passkey, and a code SHALL NOT open a session: the person SHALL still prove the passkey.

#### Scenario: Both factors
- **WHEN** a person with an authenticator app and a passkey has entered the password
- **THEN** the code page offers the passkey, and the passkey page offers the code

#### Scenario: First set-up
- **WHEN** a realm requires MFA, offers `totp` and `webauthn`, and the person holds neither
- **THEN** the set-up page offers an authenticator app and a passkey

### Requirement: The account pages offer only the methods that the realm allows
The account page SHALL show the registration of a passkey and of an authenticator app only where `mfa_methods` allows the method. A request to register a passkey elsewhere SHALL answer `403` with `HEARTH_MFA_METHOD_NOT_ALLOWED`. A user SHALL be able to delete a passkey that the realm no longer allows.

#### Scenario: Realm without passkeys
- **WHEN** `mfa_methods` is `[totp]` and a user opens the account page
- **THEN** the page has no button to register a passkey, and a direct request answers `403`

### Requirement: Recovery codes are read leniently
Hearth SHALL ignore the case of a recovery code, and spaces and dashes in it. A code SHALL stay valid for one use, however it is typed.

#### Scenario: Lower case with a dash
- **WHEN** a user types a recovery code in lower case with a dash in the middle
- **THEN** the code is accepted, and no form of it is accepted again

### Requirement: A spent e-mail code says so
When an e-mail code has expired, was used, or has no attempts left, the page SHALL say so and SHALL point to "Send a new code". The page SHALL say this only to the browser for which the code was sent. The API SHALL answer as for a wrong code.

#### Scenario: Expired code
- **WHEN** a user types the right code after it has expired
- **THEN** the page says that the code has expired or was used up

### Requirement: Authenticator apps show the product name of the realm
The `otpauth` address SHALL carry the product name of the realm, without colons, as its issuer and in its label, percent-encoded.

#### Scenario: Realm with its own name
- **WHEN** a realm sets `web.product_name: "Acme"` and a user sets up an authenticator app
- **THEN** the app shows the entry under the name "Acme"

### Requirement: The verification link of a required action works in every browser
The link in the mail of `VERIFY_EMAIL` SHALL verify the address also in a browser without the open sign-in, and SHALL sign that browser in to nothing. One case differs: an account that has no way to sign in yet and is linked to no outside provider, in a realm that allows neither `password` nor `magic_link`, goes on to the set-up of its first passkey there, as after a registration. The browser with the open sign-in SHALL go on when its page is loaded again. Any other page of a required action that is opened without an open sign-in SHALL say so and SHALL point to the browser where the user signed in.

#### Scenario: Link opened on a phone
- **WHEN** a user signs in on a computer, opens the link on a phone and confirms there
- **THEN** the address is verified, the phone has no session, and the computer goes on after a reload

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
