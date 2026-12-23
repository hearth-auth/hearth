## ADDED Requirements

### Requirement: An expired password leads to a new one
When a realm sets `password_policy.max_age_days`, a browser sign-in with a correct password that is older SHALL lead to the `UPDATE_PASSWORD` page, after the second factor if one is due, and SHALL NOT open a session before the password is changed. The expired password SHALL be accepted as the current password on that page and on the account page. A correct expired password SHALL NOT count as a failed attempt.

#### Scenario: Sign-in with an expired password
- **WHEN** `max_age_days` is 30 and a user signs in with a correct password that is 31 days old
- **THEN** the browser is sent to the page that sets a new password
- **AND** the sign-in continues after the change

### Requirement: A user without a password can set the first one
The `UPDATE_PASSWORD` page SHALL NOT ask for the current password of a user who has none, and SHALL store the new password as the user's first one.

#### Scenario: A user who signed in with a link
- **WHEN** a user without a password signs in with a sign-in link and `UPDATE_PASSWORD` is pending
- **THEN** the page asks only for the new password
- **AND** the action is completed when it is stored

### Requirement: Reused passwords are found with a pepper
The check of `password_policy.history_depth` SHALL compare a new password with the current one and with the stored earlier ones under the pepper each was hashed with. An earlier password whose pepper is no longer configured cannot be compared and SHALL NOT refuse the new one.

#### Scenario: The current password again
- **WHEN** a pepper is configured, `history_depth` is 2 and a user sets the password they already have
- **THEN** the change is refused as a reused password
