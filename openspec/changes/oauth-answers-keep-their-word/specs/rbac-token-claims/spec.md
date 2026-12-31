## ADDED Requirements

### Requirement: A scope that names an unknown permission is refused
In a request for a user, a scope in the form of a permission SHALL be `invalid_scope` when the user does not hold it, no role of the realm grants it, and the realm did not register it. A permission that the realm knows and the user does not hold is left out of the token without an error. A refresh SHALL leave out a permission that the realm no longer knows.

#### Scenario: A misspelled permission
- **WHEN** an application asks for `docs.veiw` and the realm knows only `docs.view`
- **THEN** the answer is `invalid_scope`

#### Scenario: A permission that the user lacks
- **WHEN** an application asks for `docs.view`, which a role of the realm grants, and the user lacks it
- **THEN** the token is issued without it
