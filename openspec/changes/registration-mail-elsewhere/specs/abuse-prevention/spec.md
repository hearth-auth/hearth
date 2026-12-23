## ADDED Requirements

### Requirement: A registration mail opened in another browser
The mail of a self-registration SHALL activate the account with one click only in the browser that registered. In any other browser, the page SHALL ask for the password chosen at registration, or let the person choose a new one, while the account waits for verification, its address was never verified and it has a password.

- Every answer to an accepted registration SHALL mark the browser with a cookie that is bound to the mailed link. The answer SHALL be the same for a free, a waiting, a taken and a recently deleted address, in status, body, headers and cookie names and attributes. It SHALL hash the password at the same cost.
- The right password SHALL activate the account and keep everything that was set before.
- A wrong password SHALL count like a failed sign-in, for the account and for the source address. It SHALL NOT use up the link.
- A new password SHALL follow the realm's password policy. In one write it SHALL replace the password, remove second factors, passkeys and provider links, and activate the account. It SHALL end all sessions and every link mailed to the account before. The audit log SHALL name what was removed.
- The link SHALL be used up in the write that activates the account, so it works once, also when two browsers use it at the same moment. A password that changes during the confirmation SHALL activate nothing.
- The page SHALL NOT say who registered or when.
- The mail of the first administrator and the mail of a provider sign-in SHALL NOT ask for a password.

#### Scenario: The mail is opened in the browser that registered
- **WHEN** a person registers and opens the mailed link in the same browser
- **THEN** one click activates the account

#### Scenario: The mail is opened on a phone
- **WHEN** a person registers on a computer, opens the link on a phone and enters the password of the registration
- **THEN** the account is active and the password works

#### Scenario: Somebody else registered the address
- **WHEN** the owner of the address opens the link and chooses a new password
- **THEN** the account is active, the new password works, and the password of the registration does not

#### Scenario: Nothing is entered
- **WHEN** the link is confirmed in another browser without a password
- **THEN** the account still waits, and the link still works

## MODIFIED Requirements

### Requirement: A-20 Deleted-account email reservation
Deleting a user SHALL reserve the user's normalised email address in that realm for 90 days. Creating a user and initiating an email change SHALL refuse a reserved address with `EmailReserved`, whose wire code SHALL be `HEARTH_DUPLICATE_EMAIL`, the same as `DuplicateEmail`, so a caller cannot tell "address in use" from "address reserved". A self-registration for a reserved address SHALL create no account and SHALL answer like one for a free address. An expired reservation SHALL be removed and the operation SHALL proceed. Re-registration after the cooldown SHALL create a wholly new identity with a new `UserId`; no membership, invitation, session or credential SHALL be inherited from the deleted account.

#### Scenario: Re-registration inside the cooldown
- **WHEN** an account is deleted and the same address registers itself 10 days later
- **THEN** the answer is the one for a free address, and no account is created

#### Scenario: An administrator creates the user inside the cooldown
- **WHEN** an account is deleted and an administrator creates a user with the same address 10 days later
- **THEN** the request fails with `HEARTH_DUPLICATE_EMAIL`

#### Scenario: Re-registration after the cooldown
- **WHEN** the same address registers 91 days later
- **THEN** a new user with a new `UserId` and no inherited memberships is created

#### Scenario: Reserved and in-use emails answer the same body
- **WHEN** one user create hits a reserved address and another hits an address in use
- **THEN** both responses have the same status and a byte-identical body
