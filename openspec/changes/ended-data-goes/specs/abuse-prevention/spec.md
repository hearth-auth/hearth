## ADDED Requirements

### Requirement: An expired invitation does not block a new one
Inviting an address that has an open invitation of the same organization SHALL be refused with `HEARTH_INVITATION_DUPLICATE`. An invitation that expired SHALL NOT count as open. Revoking an expired invitation SHALL leave a newer open invitation of the same address unchanged. An invitation SHALL be deleted 90 days after its `expires_at`.

#### Scenario: A new invitation after the first expired
- **WHEN** an administrator invites an address whose earlier invitation expired
- **THEN** the new invitation is created

#### Scenario: The first invitation is still open
- **WHEN** an administrator invites an address that has an open invitation
- **THEN** the server refuses

### Requirement: Deleting a user deletes the links mailed to the user
Deleting a user SHALL delete the sign-in, password, verification and address-change links of that user. After the deletion only the reservation of the address (A-20) and the audit log SHALL hold the address.

#### Scenario: A user with open links is deleted
- **WHEN** a user who asked for a password link is deleted
- **THEN** no row of the realm except the reservation holds the address
