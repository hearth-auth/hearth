## MODIFIED Requirements

### Requirement: The ID token carries auth_time
Every ID token from a code that a browser session authorized SHALL carry `auth_time` (OIDC Core §2), the time when the user signed in, in seconds. For a sign-in at Hearth this is the creation time of the session, which is when its interactive sign-in completed, including any required second factor. For a sign-in through a provider it SHALL be the time that the provider states, never later than its answer; if the provider states none, the ID token SHALL carry no `auth_time`. The same SHALL hold for the ID token of a device grant. An ID token from a code that a bearer token authorized SHALL carry the `auth_time` of the sign-in that the token's session comes from, and none if that time is not known.

#### Scenario: auth_time in the ID token
- **WHEN** a code that a browser session authorized is exchanged
- **THEN** the ID token carries `auth_time`, the time that session's sign-in completed

#### Scenario: auth_time of a provider sign-in
- **WHEN** a user returns from a provider whose ID token says `auth_time` two hours ago
- **THEN** Hearth's ID token carries that time

#### Scenario: auth_time of a code from an app's token
- **WHEN** an app authorizes a code with a token that it got two hours after the user signed in
- **THEN** the ID token of that code carries the time of the sign-in
