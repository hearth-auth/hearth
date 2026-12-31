# credential-hashing Specification

## Purpose
The Argon2id parameters used to hash user passwords.
## Requirements
### Requirement: New passwords are hashed with Argon2id at OWASP parameters
Hearth SHALL hash every new password credential with Argon2id (RFC 9106). Unless a realm overrides them, the parameters SHALL be:

| Parameter | Value | Unit | OWASP 2023 minimum |
|-----------|-------|------|--------------------|
| `memory_cost` (`m`) | 19 456 | KiB (19 MiB) | 19 456 KiB |
| `time_cost` (`t`) | 2 | iterations | 2 |
| `parallelism` (`p`) | 1 | threads | 1 |
| Algorithm | Argon2id | — | Argon2id |
| Version | 0x13 (v=19) | — | — |

These values meet or exceed the OWASP Password Storage Cheat Sheet 2023 minimum for Argon2id.

#### Scenario: A password is stored and verified
- **WHEN** a user sets a password in a realm with no cost override
- **THEN** the stored hash is Argon2id v=19 with `m=19456`, `t=2`, `p=1`
- **AND** the correct password verifies and a wrong one does not

### Requirement: A realm can raise the password hashing cost
Operators MAY raise the Argon2id memory or time cost per realm with `password_memory_cost` and `password_time_cost` in the realm's configuration. An override SHALL apply to new credentials, and to existing credentials when they are re-hashed on the next successful login.

#### Scenario: A realm raises the memory cost
- **WHEN** a realm sets `password_memory_cost: 65536` and `password_time_cost: 3`
- **THEN** passwords set in that realm afterwards are hashed with `m=65536` and `t=3`

### Requirement: A stale hash is upgraded on the next successful login
When a stored credential's Argon2id parameters differ from the realm's current configuration, Hearth SHALL re-hash the password with the current parameters on the next successful login. The upgrade SHALL be atomic: the old hash is replaced in a single storage write before the login response is returned.

#### Scenario: An operator raises the memory cost
- **WHEN** a user whose hash uses `m=19456` logs in successfully after the realm raised `password_memory_cost`
- **THEN** the stored hash carries the new memory cost before the login response is sent

#### Scenario: A failed login
- **WHEN** a login with a stale-parameter hash fails
- **THEN** the stored hash is unchanged

### Requirement: Legacy hashes are upgraded to Argon2id on login
Hearth SHALL verify legacy hashes imported from Keycloak or Auth0 migrations or through the admin user import (bcrypt, scrypt, PBKDF2-SHA256), and SHALL replace each one with an Argon2id hash on its first successful login.

#### Scenario: A migrated bcrypt credential
- **WHEN** a user whose stored hash is bcrypt logs in with the right password
- **THEN** the login succeeds
- **AND** the stored hash is now Argon2id

#### Scenario: A migrated scrypt credential with a wrong password
- **WHEN** a user whose stored hash is scrypt logs in with a wrong password
- **THEN** the login fails and the hash is unchanged

### Requirement: The default hashing parameters are pinned
A unit test SHALL pin the default Argon2id parameter values and SHALL fail CI when they are lowered. Any intentional reduction below the OWASP minimum MUST come with a security review and a `### Security` entry in `CHANGELOG.md`.

#### Scenario: A change lowers the default memory cost
- **WHEN** a change sets the default `memory_cost` below 19 456 KiB
- **THEN** the pinning test fails

### Requirement: The admin user import stores a password hash
`POST /admin/users/import` SHALL accept an optional `password_hash` for each entry, and SHALL store a well-formed bcrypt (`$2a$`, `$2b$`, `$2y$`), `$argon2id$`, `$scrypt$` or `$pbkdf2-sha256$` PHC string as the user's credential. The response SHALL NOT contain a hash.

#### Scenario: An imported bcrypt hash
- **WHEN** an import entry carries the bcrypt hash of a password
- **THEN** the user is created
- **AND** the user signs in with that password and with no other

#### Scenario: No hash
- **WHEN** an import entry carries no `password_hash`
- **THEN** the user is created with no password

### Requirement: The admin user import refuses a hash that sign-in cannot verify
The import SHALL fail an entry whose hash is in another format, is malformed, has a work factor above the ceilings that sign-in applies, or has a PBKDF2 digest shorter than 16 bytes. The entry's error SHALL name `password_hash`, and no user SHALL be created for it. The check SHALL run no key derivation.

#### Scenario: A hash in another format
- **WHEN** an import entry carries an unsalted MD5 digest
- **THEN** the entry fails with an error that names `password_hash`
- **AND** no user is created, and the other entries are imported

#### Scenario: A work factor above the ceiling
- **WHEN** an import entry carries a bcrypt hash with cost 18
- **THEN** the entry fails with an error that names the ceiling
- **AND** no user is created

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

