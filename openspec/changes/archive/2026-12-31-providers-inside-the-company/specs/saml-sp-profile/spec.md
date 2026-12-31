## ADDED Requirements

### Requirement: The display name falls back to the parts of the name
If an assertion holds no display name, but a mapped first or last name, a new account SHALL get these as its display name, first name first.

#### Scenario: First and last name only
- **WHEN** an assertion maps `first_name` to `Ada` and `last_name` to `Lovelace`, and holds no display name
- **THEN** the new account has the display name `Ada Lovelace`
