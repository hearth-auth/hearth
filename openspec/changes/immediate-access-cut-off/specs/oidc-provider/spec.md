## ADDED Requirements

### Requirement: One check decides whether a token is still alive
Hearth SHALL use the same check wherever it accepts an access token: bearer authentication, `/userinfo`, introspection, the permission decision, the tool check and token exchange. A token SHALL be refused when it has expired, when its realm is not active, when its session has ended or belongs to another user, when it was revoked, and when the app that holds it was archived or deleted after the token was issued. Introspection SHALL answer `active: false` for a token that the check refuses.

Archiving or deleting an app SHALL end all grants of the app. Withdrawing the consent for an app SHALL end that user's grants of the app, and SHALL leave the user's browser session alone. A code or a device approval that is being redeemed at that moment SHALL give no usable token, and a device approval that is being given at that moment SHALL NOT be stored. An app that is made active again SHALL NOT get back a grant from before. A resource server that checks tokens itself, without a call to Hearth, accepts them until they expire.

#### Scenario: An app is archived
- **WHEN** an administrator archives an app that holds a user's access token
- **THEN** `/userinfo` refuses the token and introspection answers `active: false`

#### Scenario: Consent is withdrawn
- **WHEN** a user withdraws the consent for an app
- **THEN** the app's access token, refresh token and unused authorization code for that user are refused
- **AND** the user stays signed in to Hearth in the browser

#### Scenario: Consent is withdrawn while a code is redeemed
- **WHEN** an app redeems an authorization code at the moment the user withdraws the consent
- **THEN** the app holds no access token or refresh token that works

#### Scenario: An app is made active again
- **WHEN** an app has an unused authorization code, is archived, and is made active again
- **THEN** the code is refused

### Requirement: An unused grant ends with the session that approved it
An authorization code and a device approval SHALL be redeemable only while the browser session that approved them is live. Hearth SHALL NOT issue an authorization code for a session that has ended. A redemption that found the browser session live at the moment of a plain sign-out counts as finished before the sign-out, and is treated like one that was.

#### Scenario: The browser signs out before the code is used
- **WHEN** a user signs out between the authorization and the code exchange
- **THEN** the exchange answers `invalid_grant`

### Requirement: A refresh needs an active user with nothing left to do
A refresh SHALL be refused with `invalid_grant` while the user is not active or has a pending required action. A required action SHALL NOT end the grant: when the user has finished it, the same refresh token SHALL work.

#### Scenario: A required action is added
- **WHEN** an administrator requires a user to change their password, and an app refreshes
- **THEN** the refresh answers `invalid_grant`
- **AND** when the action is no longer pending, the same refresh token works

### Requirement: A verification link confirms the address it was sent to
A link that verifies an email address SHALL be refused when the user's address has changed since the link was sent.

#### Scenario: The address changes before the link is opened
- **WHEN** a verification link was sent and the user's address is changed
- **THEN** the link does not verify the new address
