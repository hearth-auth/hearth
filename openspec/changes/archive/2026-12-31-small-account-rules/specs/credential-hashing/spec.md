## ADDED Requirements

### Requirement: A password change needs another password
When a user changes the password and proves the current one, Hearth SHALL refuse a new password that is the same as the current one, whatever the password history of the realm says. The refusal SHALL change nothing: the password, its age and the sessions stay.

#### Scenario: The same password again
- **WHEN** a user enters the current password also as the new one
- **THEN** Hearth refuses the change and asks for a different password
