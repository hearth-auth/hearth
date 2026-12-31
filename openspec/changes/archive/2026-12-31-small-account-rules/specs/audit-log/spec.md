## ADDED Requirements

### Requirement: One password change is one event
A password change that proves the current password SHALL write one `credential_changed` event, with the user as the actor, and no `credential_set` event. A password that is set without the current one SHALL write `credential_set`.

#### Scenario: Password change on the account page
- **WHEN** a user changes the password on the account page
- **THEN** the audit log gets one `credential_changed` event with the user as the actor
