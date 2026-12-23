## ADDED Requirements

### Requirement: A password change is never undone by a sign-in
A hash upgrade SHALL replace only the stored hash that the sign-in verified. If the password was changed in the meantime, the sign-in SHALL be checked against the new password. A password and its history SHALL be stored in one write.

#### Scenario: The password changes during an upgrade
- **WHEN** a user signs in with the old password, its hash needs an upgrade, and the password is changed before the upgrade is stored
- **THEN** the sign-in is refused, the new password works and the old password does not

#### Scenario: Two sign-ins upgrade the same hash
- **WHEN** two sign-ins with the correct password upgrade the same hash at the same moment
- **THEN** both succeed and the password keeps working

### Requirement: A password change counts only for the password it checked
A password change or a reset link SHALL store the new password only if the password that was checked, and the state in which the link was valid, still hold at the write. If the password changed in the meantime, Hearth SHALL check the request again. A password that an administrator sets has no such check.

#### Scenario: Two changes start from the same old password
- **WHEN** two requests give the correct old password and one stores its new password first
- **THEN** the other is refused as an invalid credential and the first new password works

#### Scenario: The password changes while a reset link is used
- **WHEN** the password is changed after a reset link was checked and before its new password is stored
- **THEN** the link is refused as invalid

### Requirement: A deleted user leaves no secret behind
Hearth SHALL refuse to store a password, a passkey or a TOTP secret for a user who was deleted while the request was under way.

#### Scenario: A user is deleted during an enrolment
- **WHEN** a user is deleted while a password change, a passkey registration or a TOTP enrolment is under way
- **THEN** the request is refused and no secret of the user is stored
