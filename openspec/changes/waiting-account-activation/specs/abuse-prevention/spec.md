## ADDED Requirements

### Requirement: A waiting account keeps no sign-in method when somebody else activates it
When a user update over SCIM, the admin API or the console changes the status of a `PendingVerification` account whose address is not verified, Hearth SHALL remove the account's password, password history, TOTP secret, recovery codes, passkeys and external provider links before it stores the new status. This SHALL hold for a change to `Active` and to `Disabled`. An account that is not `PendingVerification`, or whose address is verified, SHALL keep its sign-in methods. Self-registration SHALL store the account and its password in one write.

#### Scenario: The directory activates a self-registered account
- **WHEN** somebody registers an address, does not verify it, and a SCIM client then sends `active: true` for that account
- **THEN** the account is `Active`, and the password chosen at registration no longer signs in

#### Scenario: Off and on again
- **WHEN** a SCIM client sends `active: false` and then `active: true` for a waiting account
- **THEN** the password chosen at registration no longer signs in

#### Scenario: An account that never waited
- **WHEN** an active user is disabled and enabled again
- **THEN** the user's password still signs in
