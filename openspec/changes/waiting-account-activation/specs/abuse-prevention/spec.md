## ADDED Requirements

### Requirement: A waiting account keeps no sign-in method when somebody else activates it
When a user update over SCIM, the admin API or the console changes the status of a `PendingVerification` account whose address is not verified and that never left that status before, Hearth SHALL remove the account's password, password history, TOTP secret, recovery codes, passkeys and external provider links in the same write as the new status. This SHALL hold for a change to `Active` and to `Disabled`. Hearth SHALL end the account's sessions before that write, and a verification, magic or password link issued before it SHALL no longer work. This SHALL hold on every node, whatever its clock says, and for a link that is opened at the same moment. An account that is not `PendingVerification`, whose address is verified, or that an administrator set back to `PendingVerification` SHALL keep its sign-in methods. Self-registration SHALL store the account and its password in one write.

Hearth SHALL record which kinds of methods were removed in the audit log, never a value. The admin API SHALL name them in the response header `Hearth-Removed-Sign-In-Methods`. The console SHALL say it on the edit page before the change and on the user's page after it, and SHALL let an administrator set a password only for a user who has no sign-in method, or whose methods the same save removes. A password that the realm's rules refuse SHALL leave the user as it was.

A verification or magic link SHALL prove only the address that it was sent to: after a change of the account's address it SHALL no longer work.

#### Scenario: The directory activates a self-registered account
- **WHEN** somebody registers an address, does not verify it, and a SCIM client then sends `active: true` for that account
- **THEN** the account is `Active`, and the password chosen at registration no longer signs in

#### Scenario: Off and on again
- **WHEN** a SCIM client sends `active: false` and then `active: true` for a waiting account
- **THEN** the password chosen at registration no longer signs in

#### Scenario: An account that never waited
- **WHEN** an active user is disabled and enabled again
- **THEN** the user's password still signs in

#### Scenario: Set back to waiting by an administrator
- **WHEN** an administrator sets an active user to `PendingVerification` and then to `Active`
- **THEN** the user's password still signs in, and links mailed before no longer work

#### Scenario: An imported account
- **WHEN** a user is imported as `PendingVerification` with a password hash, and an administrator then activates it
- **THEN** the imported password no longer signs in, because its source never verified the address

#### Scenario: A realm without email
- **WHEN** an administrator activates a waiting account on the console's edit page and enters a new password there
- **THEN** the new password signs in, and the one chosen at registration does not

#### Scenario: The address changes after the mail
- **WHEN** a verification link is sent to an address and the account then gets another address
- **THEN** the link answers as an invalid link does, and the new address stays unverified
