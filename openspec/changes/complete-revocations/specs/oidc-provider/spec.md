## ADDED Requirements

### Requirement: A revocation says when it is not complete
Revoking a session SHALL end every refresh token that was issued for it. If one of them cannot be ended, Hearth SHALL still end the others and SHALL answer with the error. A repeated request SHALL end what is left.

#### Scenario: One grant cannot be ended
- **WHEN** a session is revoked and the write that ends its refresh token fails
- **THEN** the request answers with the error, the session is ended, and the same request ends the refresh token when it is sent again

#### Scenario: A refresh during a revocation
- **WHEN** a refresh succeeds after a revocation of the same grant has read it and before the revocation is stored
- **THEN** the revocation ends the newest refresh token too

### Requirement: A deleted user leaves no grant behind
Deleting a user SHALL delete the stored records of the user's sessions, refresh tokens and delegations. A token that was issued in the user's name SHALL be refused.

#### Scenario: A user with delegations is deleted
- **WHEN** a user is deleted after an agent exchanged the user's token
- **THEN** the token of the agent is refused and no record of the delegation is left
