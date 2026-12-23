## MODIFIED Requirements

### Requirement: A-42 Mass revocation on sensitive mutations
`change_password`, `set_password`, a password reset, an email change, MFA disablement, the removal of a passkey, and a user status other than active SHALL revoke all of the user's sessions and refresh-token families. The caller MAY keep the active session with a `keep_current = true` opt-in. The revocation SHALL emit a `security.sessions_revoked` audit event and webhook.

The change and the end of the sessions SHALL be one write. Sign-ins that go on during the revocation SHALL NOT hold it off: after a few attempts, Hearth stores the change with the end of the sessions it knows of, and ends the sessions opened meanwhile in a second write. When that second write fails, the change stays stored, the request SHALL answer with an error, and a retry SHALL end the sessions that are left: the same change of the status again, ending all sessions, or the next successful change of the password. A session that is being created at that moment from an earlier proof SHALL NOT be stored. The revocation SHALL also end what was started before it and is not used yet: authorization codes, approved device codes, sign-in links, links that set a password, and sign-ins that wait for a second factor or a required action. Suspending a realm ends sign-in links, but SHALL NOT end a link that sets a password. Suspending a realm SHALL end all of its sessions; when a session cannot be ended, the request SHALL answer with an error.

#### Scenario: Password rotation after a phish
- **WHEN** a user changes their password while an attacker holds another session
- **THEN** the attacker's session and refresh tokens stop working

#### Scenario: A user is disabled again after an error
- **WHEN** disabling a user answered with an error and left a session open, and the administrator disables the user again
- **THEN** the user has no live session afterwards

#### Scenario: A non-sensitive profile edit
- **WHEN** a user changes only their display name
- **THEN** no session is revoked

#### Scenario: A sign-in is half finished when the password changes
- **WHEN** a sign-in has passed the password and waits for the second factor, and the password is changed
- **THEN** the second factor does not complete that sign-in

#### Scenario: All sessions end during a required action
- **WHEN** a user submits the last required action of a sign-in, and an administrator ends all sessions of the user at that moment
- **THEN** the user has no live session afterwards, and signs in again

#### Scenario: A password link from before the user was disabled
- **WHEN** a password reset link was sent to a user, and an administrator disables the user and enables the user again
- **THEN** the link does not set a password

#### Scenario: A user is disabled and enabled again
- **WHEN** a sign-in link was sent to a user, and an administrator disables the user and enables the user again
- **THEN** the link does not sign the user in

#### Scenario: A realm is suspended and resumed
- **WHEN** a sign-in link was sent to a user, and an administrator suspends the realm and resumes it
- **THEN** the link does not sign the user in

#### Scenario: A grant is redeemed while the user is disabled
- **WHEN** a device redeems its approval at the moment an administrator disables the user
- **THEN** the user has no live session afterwards
