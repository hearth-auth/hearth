## MODIFIED Requirements

### Requirement: A-19 Email-change re-verification
The user email-change flow SHALL take effect only after the new address is verified with a separate token. An email change made by an operator or over SCIM SHALL take effect at once and SHALL set `email_verified = false`. A signed-in user SHALL be able to ask for a change on the account page, after proving their strongest sign-in method again. An account that has a SCIM `externalId` SHALL NOT change its address itself.

Initiating a change SHALL validate and normalise the new address, check uniqueness and the A-20 reservation, generate a 32-byte cryptographically random token, store only `SHA-256(token)`, and emit an `EmailChangeInitiated` audit event; the caller delivers the token to the new address. Confirming SHALL enforce a 24-hour expiry and single use, swap the email indexes atomically, set `email_verified = true`, revoke all of the user's sessions, and emit an `EmailChangeConfirmed` audit event. `EmailChangeConfirmed` SHALL use failure policy `FailOperation`; the other audit writes SHALL use `LogOnly`. A token SHALL be invalid after the access of the user was ended (A-42), also when that happens during the confirmation.

The account page SHALL answer the same text, and SHALL send the same message to the current address, whether or not the new address is available. The current address SHALL get a message when a change is asked for and when it has taken effect. A user SHALL be able to ask at most 3 times per hour, and a new address SHALL get at most 3 links per hour.

| Error | Condition |
|-------|-----------|
| `EmailChangeTokenInvalid` (`HEARTH_EMAIL_CHANGE_TOKEN_INVALID`) | Token not found, expired, already consumed, or older than the last end of the user's access |
| `DuplicateEmail` | New address already registered |
| `EmailReserved` | New address is under the A-20 cooldown |

#### Scenario: The change is confirmed
- **WHEN** a user confirms an email change with a valid token inside 24 hours
- **THEN** the new address is active and verified, and all of the user's sessions are revoked

#### Scenario: The token is replayed
- **WHEN** the same confirmation token is used a second time
- **THEN** the request fails with `HEARTH_EMAIL_CHANGE_TOKEN_INVALID`

#### Scenario: The sessions are ended before the link is opened
- **WHEN** a change was asked for, all sessions of the user are ended, and the link is opened afterwards
- **THEN** the address stays as it was

#### Scenario: The new address belongs to another account
- **WHEN** a user asks to change to an address that another account uses
- **THEN** the page shows the same text as for a free address, the current address gets the same message, and the other account's address gets none

#### Scenario: A user asks again and again
- **WHEN** a user asks for a fourth change within an hour
- **THEN** the page answers `429` and no message is sent

#### Scenario: A directory manages the account
- **WHEN** the account has a SCIM `externalId`
- **THEN** the page offers no change, and an open link does not change the address
