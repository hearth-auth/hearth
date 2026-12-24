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

### Requirement: A clock far ahead deletes nothing by age
The server SHALL store the time of its cleanup. When the clock is more than one day ahead of that time, the cleanup and the audit prune SHALL delete nothing until the server has run for about 24 hours. Without a stored time, the newest audit event from before the start SHALL take its place. In a cluster the leader decides. Each start in such a pause SHALL log a warning that names both times.

#### Scenario: A start with a clock 100 days ahead
- **WHEN** a server starts with a clock 100 days ahead
- **THEN** no audit event and no expired row is deleted for about 24 hours

### Requirement: A pause of the cleanup ends
The server SHALL store how long a pause has lasted, so that a restart does not begin it again. The pause SHALL end when the clock is corrected.

#### Scenario: Daily restarts after a long stop
- **WHEN** a server that was switched off for three days restarts after every 23 hours
- **THEN** the cleanup goes on in the second run

#### Scenario: The clock is corrected
- **WHEN** the clock is corrected during the pause
- **THEN** the next run deletes only what is expired by the right clock
