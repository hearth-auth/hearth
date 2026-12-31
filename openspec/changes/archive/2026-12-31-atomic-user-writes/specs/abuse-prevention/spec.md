## ADDED Requirements

### Requirement: A user record and its email address change together
Hearth SHALL check a whole user update before it stores any part of it, and SHALL store the user record and its email address in one step. An update SHALL apply to the record as it is at the moment of the write, so that it never undoes another change to the same user. An email address SHALL belong to at most one user of a realm, for any number of requests at once and on every cluster node.

#### Scenario: One field of an email change is refused
- **WHEN** an update carries a new email address and a display name that is not valid
- **THEN** the update is refused
- **AND** the user is still found under the old address, and the corrected update succeeds

#### Scenario: A user is disabled during another update
- **WHEN** an administrator disables a user while another request changes the same user's name
- **THEN** the user is disabled and has the new name

#### Scenario: One address is registered twice at once
- **WHEN** two requests create a user with the same email address at the same moment
- **THEN** one user is created
- **AND** the other request answers `HEARTH_DUPLICATE_EMAIL`

#### Scenario: Two required actions are added at once
- **WHEN** two requests each add one required action to the same user at the same moment
- **THEN** the user has both actions

#### Scenario: An address in its hold period
- **WHEN** an administrator creates a user with, or moves a user to, the address of a user who was deleted less than 90 days ago
- **THEN** the request answers `HEARTH_DUPLICATE_EMAIL`

#### Scenario: An address change is repeated after its answer was lost
- **WHEN** an address change was stored but its answer was lost, and the same request is sent again
- **THEN** the user's sessions from before the change have ended
