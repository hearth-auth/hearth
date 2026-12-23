## ADDED Requirements

### Requirement: A password change is never undone by a sign-in
A hash upgrade SHALL replace only the stored hash that the sign-in verified. If the password was changed in the meantime, the sign-in SHALL be checked against the new password. A password and its history SHALL be stored in one write.

#### Scenario: The password changes during an upgrade
- **WHEN** a user signs in with the old password, its hash needs an upgrade, and the password is changed before the upgrade is stored
- **THEN** the sign-in is refused, the new password works and the old password does not

#### Scenario: Two sign-ins upgrade the same hash
- **WHEN** two sign-ins with the correct password upgrade the same hash at the same moment
- **THEN** both succeed and the password keeps working
