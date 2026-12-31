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
The import SHALL fail an entry whose hash is in another format, is malformed, has a work factor above the ceilings that sign-in applies or above the import limit, or has a PBKDF2 digest shorter than 16 bytes. The entry's error SHALL name `password_hash`, and no user SHALL be created for it. For a work factor above the import limit, the error SHALL name the parameter and the limit. The check SHALL run no key derivation.

The import limit SHALL be:

| Format | Import limit |
|--------|--------------|
| Argon2id | `m` of 155 648 KiB and `m` × `t` of 311 296, each 8 times the default parameters; or the Argon2id cost of the realm when that is higher |
| bcrypt | cost 13 |
| scrypt | N × r × p of `ln=17,r=8,p=1` |
| PBKDF2-SHA256 | 1 200 000 rounds (iterations × started 32-byte blocks of the digest), a salt of 64 bytes and a digest of 64 bytes |

`hearth migrate keycloak` and `hearth migrate auth0` SHALL apply the same check. They SHALL import a user whose hash fails it without a password, and SHALL name the user in the report. With `--config`, the cost of the realm SHALL come from `auth` and from the entry in `realms` with the name of the imported realm; a cost that the server refuses at start-up SHALL stop the import before it writes anything.

The import limit SHALL NOT apply to a stored hash: sign-in verifies it up to the ceilings of sign-in. For PBKDF2-SHA256, these ceilings SHALL be 2 000 000 iterations, 4 000 000 rounds, a salt of 1024 bytes and a digest of 1024 bytes, and sign-in SHALL check them before any derivation. A restore of a Hearth backup SHALL keep every hash.

#### Scenario: A hash in another format
- **WHEN** an import entry carries an unsalted MD5 digest
- **THEN** the entry fails with an error that names `password_hash`
- **AND** no user is created, and the other entries are imported

#### Scenario: A work factor above the ceiling
- **WHEN** an import entry carries a bcrypt hash with cost 14
- **THEN** the entry fails with an error that names the import limit
- **AND** no user is created

#### Scenario: A realm with a higher Argon2id cost
- **WHEN** a realm hashes with `m=131072,t=4` and an import entry carries an Argon2id hash with that cost
- **THEN** the user is created with that hash

#### Scenario: A stored hash above the import limit
- **WHEN** a user's stored hash is above the import limit and below the ceilings of sign-in
- **THEN** the user signs in with the right password

#### Scenario: A migrated hash above the import limit
- **WHEN** `hearth migrate auth0` reads a user whose bcrypt hash has cost 14
- **THEN** the user is imported without a password, and the report names the user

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

### Requirement: Password hashing runs behind a bounded admission gate
Every Argon2id operation that a request causes SHALL take a permit from a KDF admission gate before it runs. This includes hashing and verifying user passwords and recovery codes, re-hashing a stale or legacy credential, and verifying an Argon2id client secret. A request that waits for its first permit SHALL hold no request-handling thread while it waits. A request that released its permit and hashes again SHALL wait for a new permit for at most 10 seconds, on a thread that handles no other request.

The server SHALL have two gates:

- The **shared** gate serves the Argon2id operations of the accounts and clients of tenant realms. It has `max_in_flight` permits.
- The **admin** gate serves the accounts of the system realm: admin console login, their recovery codes, their proofs of identity and their password changes. It has `admin_max_in_flight` permits. Admin console login SHALL NOT take a permit from the shared gate.

A request that gets no permit within its queue wait SHALL be shed: it SHALL get `503 Service Unavailable` with `Retry-After` set to `retry_after_seconds`, and its Argon2id operation SHALL NOT run. Each gate SHALL count its sheds.

| Key (`security.password.kdf.*`) | Default | Meaning |
|-----|---------|---------|
| `max_in_flight` | host core count | Permits in the shared gate |
| `admin_max_in_flight` | `2` | Permits in the admin gate |
| `max_queue_wait_ms` | `250` | Queue wait of an untrusted request in the shared gate |
| `trusted_max_queue_wait_ms` | `2500` | Queue wait of a trusted sign-in attempt in the shared gate |
| `admin_max_queue_wait_ms` | `2500` | Queue wait in the admin gate |
| `retry_after_seconds` | `1` | `Retry-After` value on a shed response |
| `pressure_window_secs` | `10` | How long the shared gate stays under pressure after it shed an untrusted login-form attempt |
| `nice` | `10` | CPU priority offset of Argon2id work; `0` disables it |

An explicit `0` for `max_in_flight`, `admin_max_in_flight`, `max_queue_wait_ms`, `trusted_max_queue_wait_ms` or `admin_max_queue_wait_ms` SHALL be refused at startup. So SHALL a `pressure_window_secs` of `0`, a `max_in_flight` or `admin_max_in_flight` above `1024`, and a `nice` value outside `0` to `19`.

#### Scenario: Concurrent hashing is bounded
- **WHEN** more password sign-ins arrive at once than the shared gate has permits
- **THEN** no more than `max_in_flight` Argon2id operations run at the same time in the shared gate

#### Scenario: An untrusted request waits too long
- **WHEN** an untrusted request waits `max_queue_wait_ms` for a shared permit and gets none
- **THEN** it receives `503` with `Retry-After: 1`
- **AND** no Argon2id work is done for it

#### Scenario: A tenant flood does not block the operator
- **WHEN** every shared permit is held by a flood against a tenant realm's login form
- **THEN** an admin console login still gets a permit from the admin gate

#### Scenario: A zero bound is refused
- **WHEN** `hearth.yaml` sets `security.password.kdf.max_in_flight: 0`
- **THEN** the server refuses to start and names the key

### Requirement: The shared gate admits trusted sign-in attempts first
The shared gate SHALL classify each waiter as trusted or untrusted. A login-form attempt that A-53 trusts SHALL be a trusted waiter. Every other request SHALL be an untrusted waiter. When a permit becomes free and a trusted waiter is queued, the gate SHALL give the permit to the trusted waiter that has waited longest. The gate SHALL give a permit to an untrusted waiter only when no trusted waiter is queued.

#### Scenario: A real user gets ahead of a flood
- **WHEN** every shared permit is held and many untrusted attempts are queued
- **AND** a trusted attempt then joins the queue
- **THEN** the trusted attempt gets the next permit that becomes free

#### Scenario: A trusted attempt waits longer before it is shed
- **WHEN** a trusted attempt is queued while untrusted attempts are being shed after `max_queue_wait_ms`
- **THEN** the trusted attempt is not shed before `trusted_max_queue_wait_ms`

### Requirement: A permit covers the Argon2id work only
A request SHALL release its KDF permit when its Argon2id work ends. Between the admission and that work it MAY read the records that the work needs and claim the one attempt that the work decides. For a password sign-in, the permit SHALL cover the credential verify and, when the credential needs one, the computation of its re-hash. The request SHALL release the permit before it stores a new hash, runs the second-factor check or the required-action check, issues a session or writes the audit event of the sign-in. The `hearth_kdf_compute_seconds` histogram SHALL measure only the Argon2id work.

There are two exceptions. When an administrator saves the user form with a new password, the request SHALL hold its permit from the start of the save until the hash is done, and that includes the write of the other fields. When a user asks for new recovery codes, the request SHALL hold its permit from the check of the confirming code until the new codes are stored. Thus a request that the gate sheds changes nothing.

Argon2id work that runs without a request, or in a request that did not ask for a permit, SHALL take a permit of the shared gate for each hash.

#### Scenario: Session issuance runs after the permit is released
- **WHEN** a password sign-in verifies and then creates a session
- **THEN** the shared gate counts the permit as free before the session is written

#### Scenario: A new password is stored without a permit
- **WHEN** a user changes a password, resets it with an emailed link, or registers with one
- **THEN** the shared gate counts the permit as free before the credential is written

#### Scenario: A recovery code is not spent on a request that is shed
- **WHEN** a user confirms with a recovery code that they want new recovery codes
- **THEN** the request still holds its permit when the used code is marked as spent
- **AND** the hashes of the new codes run under the same permit

#### Scenario: A link in a mail survives a shed
- **WHEN** a user opens the verification link in another browser and sets a new password, and the gate sheds the hash of that password
- **THEN** the answer is `503 Service Unavailable` with `Retry-After`
- **AND** the same link activates the account later

#### Scenario: The compute metric measures the hash
- **WHEN** a password sign-in completes
- **THEN** the `hearth_kdf_compute_seconds` observation for it does not include the time spent in session issuance

### Requirement: The shared gate reports pressure
The shared gate SHALL be under pressure from the moment it sheds an untrusted login-form attempt until `pressure_window_secs` pass with no such shed. A shed of another request, for example a client-secret check, SHALL NOT put the gate under pressure. The gauge `hearth_kdf_pressure` SHALL be `1` while the gate is under pressure and `0` otherwise. Reading the pressure state SHALL NOT take a lock that a gate operation holds.

#### Scenario: A shed starts the pressure window
- **WHEN** the shared gate sheds an untrusted login-form attempt
- **THEN** `hearth_kdf_pressure` is `1`

#### Scenario: Pressure ends
- **WHEN** `pressure_window_secs` pass with no shed of an untrusted login-form attempt
- **THEN** `hearth_kdf_pressure` is `0`

### Requirement: Passkey sign-in takes no hashing permit
A passkey sign-in SHALL NOT take a permit from any KDF admission gate. A shed by the shared gate SHALL NOT refuse a passkey sign-in.

#### Scenario: Passkeys work during a password flood
- **WHEN** every shared permit is held and the gate sheds untrusted password attempts
- **THEN** a passkey sign-in with a valid assertion succeeds

### Requirement: Password hashing yields CPU to request handling
On Linux, the threads that run Argon2id work SHALL run at a nice value `nice` higher than the threads that handle requests. When `nice` is `0`, they SHALL run at the same priority. On other platforms, the setting SHALL have no effect, and the server SHALL log once at startup that it is ignored.

#### Scenario: Hashing threads run at a lower priority
- **WHEN** the server runs on Linux with `security.password.kdf.nice: 10`
- **THEN** each thread that runs Argon2id work has a nice value 10 higher than the request-handling threads

#### Scenario: The priority change is turned off
- **WHEN** the server runs with `security.password.kdf.nice: 0`
- **THEN** the threads that run Argon2id work have the same nice value as the request-handling threads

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

### Requirement: A demanded new password differs from the current one
When a required action or `password_policy.max_age_days` demands a new password, and when a user sets a password with a reset link, Hearth SHALL refuse the current password, whatever `history_depth` is. A current password whose pepper is no longer configured cannot be compared and SHALL NOT refuse the new one. A refused password SHALL NOT use the reset link up and SHALL NOT end the required action.

#### Scenario: The same password again
- **WHEN** a sign-in demands a new password and the user types the current one as the new one
- **THEN** the page says that the password must be different, and the action stays pending

#### Scenario: Reset link
- **WHEN** a user opens a reset link and types the current password
- **THEN** Hearth refuses it, and the link still works with another password

### Requirement: A missing pepper is reported and locks nobody
When a stored password needs a pepper version that the server does not have, the server SHALL refuse the sign-in, SHALL NOT count the attempt against the account (the limit for the source address still counts it), and SHALL log one error per process that names `security.password.pepper` and the version. The answer to the caller SHALL be the same as for a wrong password.

#### Scenario: The pepper is removed from the configuration
- **WHEN** a user signs in more often than the lockout limit while the pepper is missing, and the operator then restores it
- **THEN** no account is locked, the log has one error, and the right password works at once

### Requirement: A password change needs another password
When a user changes the password and proves the current one, Hearth SHALL refuse a new password that is the same as the current one, whatever the password history of the realm says. The refusal SHALL change nothing: the password, its age and the sessions stay.

#### Scenario: The same password again
- **WHEN** a user enters the current password also as the new one
- **THEN** Hearth refuses the change and asks for a different password

