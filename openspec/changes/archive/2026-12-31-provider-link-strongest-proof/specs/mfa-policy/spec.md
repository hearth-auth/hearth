## ADDED Requirements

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
