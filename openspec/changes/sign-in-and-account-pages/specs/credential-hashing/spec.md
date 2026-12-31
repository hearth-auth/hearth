## ADDED Requirements

### Requirement: A demanded new password differs from the current one
When a required action or `password_policy.max_age_days` demands a new password, and when a user sets a password with a reset link, Hearth SHALL refuse the current password, whatever `history_depth` is. A current password whose pepper is no longer configured cannot be compared and SHALL NOT refuse the new one. A refused password SHALL NOT use the reset link up and SHALL NOT end the required action.

#### Scenario: The same password again
- **WHEN** a sign-in demands a new password and the user types the current one as the new one
- **THEN** the page says that the password must be different, and the action stays pending

#### Scenario: Reset link
- **WHEN** a user opens a reset link and types the current password
- **THEN** Hearth refuses it, and the link still works with another password

### Requirement: A missing pepper is reported and locks nobody
When a stored password needs a pepper version that the server does not have, the server SHALL refuse the sign-in, SHALL NOT count the attempt against the account (the limit for the source address still counts it), and SHALL log one error per process that names `security.password.pepper` and the version. The answer to the caller SHALL be the same as for a wrong password.

#### Scenario: The pepper is removed from the configuration
- **WHEN** a user signs in more often than the lockout limit while the pepper is missing, and the operator then restores it
- **THEN** no account is locked, the log has one error, and the right password works at once
