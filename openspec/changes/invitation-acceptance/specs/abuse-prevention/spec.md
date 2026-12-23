## ADDED Requirements

### Requirement: Who can accept an organization invitation
An invitation SHALL be accepted only by the owner of the invited address. When an account with that address exists, the server SHALL require a session of that account and SHALL refuse any other caller with `HEARTH_INVITATION_REQUIRES_SIGN_IN`. When no account exists, the server SHALL require a password that meets the realm's rules, and SHALL create the account as active with a verified address. An account that waits for verification and was never verified SHALL be treated as new, and its earlier sign-in methods SHALL be removed. The account, the membership and the spent invitation SHALL be stored in one conditional write. The mailed link SHALL name the realm of the organization.

#### Scenario: An existing user opens the link without a session
- **WHEN** the invited address has an account and nobody is signed in
- **THEN** the page asks the person to sign in, and no membership is created

#### Scenario: Another user is signed in
- **WHEN** a user with a different address accepts the invitation
- **THEN** the server refuses, and the invitation stays open

#### Scenario: A new person accepts
- **WHEN** the invited address has no account and the person sets a valid password
- **THEN** the account is active, its address is verified, it is a member, and the link does not work again

#### Scenario: The password is refused
- **WHEN** the password does not meet the realm's rules
- **THEN** no account is created and the invitation stays open

### Requirement: Registration with an invitation
In a realm with `mode: invite_only`, registration SHALL succeed only with the token of an open invitation for the same address, and SHALL accept that invitation in the same step. A token that is missing, unknown, expired, spent or for another address SHALL be refused.

#### Scenario: The invited address registers
- **WHEN** a person registers with the token of an open invitation for their address
- **THEN** the account is active and is a member of the organization

#### Scenario: The token belongs to another address
- **WHEN** a person registers with a token that was sent to another address
- **THEN** registration is refused
