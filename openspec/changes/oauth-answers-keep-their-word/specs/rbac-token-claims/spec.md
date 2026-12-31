## ADDED Requirements

### Requirement: A scope that names an unknown permission is refused
In a request for a user, a scope in the form of a permission SHALL be `invalid_scope` when the user does not hold it, no role of the realm grants it, no user of the realm holds it directly, and the realm did not register it. The device-authorization endpoint SHALL refuse such a scope before it gives out a code. A permission that the realm knows and the user does not hold is left out of the token without an error. A refresh SHALL leave out a permission that the realm no longer knows.

#### Scenario: A misspelled permission
- **WHEN** an application asks for `docs.veiw` and the realm knows only `docs.view`
- **THEN** the answer is `invalid_scope`

#### Scenario: A misspelled permission in a device request
- **WHEN** a device asks for `docs.veiw` at the device-authorization endpoint and the realm does not know it
- **THEN** the answer is `400 invalid_scope` and no code exists

#### Scenario: A permission that somebody else holds directly
- **WHEN** an application asks for `beta.access`, which no role grants and one other user holds directly
- **THEN** the token is issued without it

#### Scenario: A permission that the user lacks
- **WHEN** an application asks for `docs.view`, which a role of the realm grants, and the user lacks it
- **THEN** the token is issued without it
