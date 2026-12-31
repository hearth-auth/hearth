## MODIFIED Requirements

### Requirement: A-19 Email-change re-verification
The user email-change flow SHALL take effect only after the new address is verified with a separate token. An email change made by an operator or over SCIM SHALL take effect at once and SHALL set `email_verified = false`. A signed-in user SHALL be able to ask for a change on the account page, after proving their strongest sign-in method again. An account that has a SCIM `externalId` SHALL NOT change its address itself.

Initiating a change SHALL validate and normalise the new address, check uniqueness and the A-20 reservation, generate a 32-byte cryptographically random token, store only `SHA-256(token)`, and emit an `EmailChangeInitiated` audit event; the caller delivers the token to the new address. Confirming SHALL enforce a 24-hour expiry and single use, swap the email indexes atomically, set `email_verified = true`, revoke all of the user's sessions, and emit an `EmailChangeConfirmed` audit event. `EmailChangeConfirmed` SHALL use failure policy `FailOperation`; the other audit writes SHALL use `LogOnly`. A token SHALL be invalid after the access of the user was ended (A-42), also when that happens while the sign-in method is proved again or during the confirmation. In a realm with the registration policy `domain_restricted`, a user SHALL only change to an address of an allowed domain, checked when the change is asked for and when it is confirmed; a change by an operator or over SCIM is not checked.

The page of the link SHALL change the address only in a browser that is signed in to the account that asked. In any other browser it SHALL ask for a sign-in to that account, and SHALL NOT say which account it is. After the sign-in it SHALL name the account and the new address.

The link SHALL go to the normalised address. The account page SHALL answer the same text, do the same writes, and SHALL send the same message to the current address, whether or not the new address is available. The current address SHALL get a message when a change is asked for and when it has taken effect. A user SHALL be able to ask at most 3 times per hour, and a new address SHALL get at most 3 links per hour.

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

#### Scenario: The sessions are ended while the user proves the sign-in method
- **WHEN** a user asks for a change, and all sessions of the user are ended while the password is checked
- **THEN** no link of this request changes the address

#### Scenario: The realm allows only some domains
- **WHEN** the policy is `domain_restricted` and the new address has another domain, or its domain is removed from the list before the link is confirmed
- **THEN** the address stays as it was

#### Scenario: Somebody else opens the link
- **WHEN** the link is opened in a browser without a session of the account that asked
- **THEN** the page asks for a sign-in, does not name the account, and the address stays as it was

#### Scenario: The new address belongs to another account
- **WHEN** a user asks to change to an address that another account uses
- **THEN** the page shows the same text as for a free address, the current address gets the same message, and the other account's address gets none

#### Scenario: A user asks again and again
- **WHEN** a user asks for a fourth change within an hour
- **THEN** the page answers `429` and no message is sent

#### Scenario: A directory manages the account
- **WHEN** the account has a SCIM `externalId`
- **THEN** the page offers no change, and an open link does not change the address

### Requirement: A-20 Deleted-account email reservation
Deleting a user SHALL reserve the user's normalised email address in that realm for 90 days. Changing the address of a user, by the user, an operator or SCIM, SHALL reserve the old address for 90 days with the ID of that user. Deleting the user SHALL start the 90 days again for the former addresses that are still reserved for the user.

Creating a user and changing an address SHALL refuse a reserved address with `EmailReserved`, whose wire code SHALL be `HEARTH_DUPLICATE_EMAIL`, the same as `DuplicateEmail`, so a caller cannot tell "address in use" from "address reserved". There are three exceptions. The user whose ID the reservation holds SHALL be able to take the address back. A create with the SCIM provisioning token of the realm SHALL NOT be refused because of a reservation, because the directory decides who has the address. A self-registration without an invitation for a reserved address, and a change that a user asks for on the account page, SHALL change nothing and SHALL answer as for a free address.

An expired reservation SHALL be removed when the address is taken, and the operation SHALL proceed. The background cleanup SHALL delete an expired reservation without the ID of a user; one with an ID SHALL stay while that user exists. Re-registration after the cooldown SHALL create a wholly new identity with a new `UserId`; no membership, invitation, session or credential SHALL be inherited from the deleted account.

A start SHALL NOT create a user of `seed_users` while an existing user holds the reservation of that address, also when the 90 days are over. It SHALL log this once per start.

#### Scenario: Re-registration inside the cooldown
- **WHEN** an account is deleted and the same address registers itself 10 days later
- **THEN** the answer is the one for a free address, and no account is created

#### Scenario: An administrator creates the user inside the cooldown
- **WHEN** an account is deleted and an administrator creates a user with the same address 10 days later
- **THEN** the request fails with `HEARTH_DUPLICATE_EMAIL`

#### Scenario: A directory creates a user again
- **WHEN** a client with the realm's SCIM provisioning token deletes a user and then creates a user with the same address
- **THEN** the create succeeds with a new `UserId`
- **AND** nothing of the deleted account is inherited

#### Scenario: Re-registration after the cooldown
- **WHEN** the same address registers 91 days later
- **THEN** a new user with a new `UserId` and no inherited memberships is created

#### Scenario: The cleanup runs after the cooldown
- **WHEN** the cleanup runs 91 days after an account was deleted, also on an almost full disk
- **THEN** no row holds the address of that account

#### Scenario: Reserved and in-use emails answer the same body
- **WHEN** one user create hits a reserved address and another hits an address in use
- **THEN** both responses have the same status and a byte-identical body

#### Scenario: The old address after a change
- **WHEN** a user changed the address, and another account asks for the old address within 90 days
- **THEN** it is refused, and the user who had it can change back to it

#### Scenario: A user of the file changed the address
- **WHEN** a user that `seed_users` created has changed the address, and the server starts again
- **THEN** no second account is created
