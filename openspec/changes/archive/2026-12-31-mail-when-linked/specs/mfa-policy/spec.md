## ADDED Requirements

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
