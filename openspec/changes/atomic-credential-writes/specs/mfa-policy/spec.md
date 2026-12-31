## ADDED Requirements

### Requirement: A removed second factor stays removed
Using or renaming a passkey, checking a TOTP or recovery code, and making new recovery codes SHALL change only the factor record that was read. If the factor was removed in the meantime, the request SHALL fail and SHALL NOT store the factor again. An enrolment SHALL NOT replace a TOTP factor that was confirmed in the meantime.

#### Scenario: A passkey is removed during a sign-in
- **WHEN** a passkey is removed after a sign-in with it has started and before the sign-in is stored
- **THEN** the sign-in is refused and the passkey stays removed

#### Scenario: TOTP is turned off during a code check
- **WHEN** TOTP is turned off while a correct TOTP or recovery code is being checked
- **THEN** the check fails and TOTP stays off

### Requirement: A discoverable passkey ID has one owner in a realm
A registration SHALL be refused when its credential ID is already registered as a discoverable passkey in the realm, or already belongs to the same user. Removing a passkey or its user SHALL keep an index entry that belongs to another user.

#### Scenario: A credential ID that is already registered
- **WHEN** a user registers a credential ID that another user registered as a discoverable passkey
- **THEN** the registration is refused and the first user can still sign in with the passkey

#### Scenario: The second registration does not report a discoverable passkey
- **WHEN** a user registers a credential ID that another user registered as a discoverable passkey, and the browser does not report the new one as discoverable
- **THEN** the registration is refused

### Requirement: The limit on mailed sign-in codes counts simultaneous requests
Hearth SHALL mail at most five sign-in codes to one address in one resend window, also when the requests arrive at the same moment.

#### Scenario: Two requests for the last code
- **WHEN** four codes were sent and two requests arrive at the same moment
- **THEN** one code is sent and the other request is refused as rate limited
