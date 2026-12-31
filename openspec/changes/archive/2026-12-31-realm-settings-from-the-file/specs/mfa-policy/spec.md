## ADDED Requirements

### Requirement: A role can require MFA
Hearth SHALL require MFA of a user who holds a role that `realms.<name>.auth.mfa_required_roles` names. It SHALL count every way to hold the role: a direct assignment, an assignment to a group or to a group that holds the group, a role whose parent it is, and an assignment or an additional role in one of the user's organizations. A failed lookup of the roles SHALL fail the sign-in.

#### Scenario: The role comes from a group
- **WHEN** the realm lists `admins`, and a group of the user holds `admins`
- **THEN** the user must use MFA

#### Scenario: The role counts in one organization only
- **WHEN** the realm lists `admins`, and the user holds `admins` in one organization
- **THEN** the user must use MFA for each sign-in to the realm
