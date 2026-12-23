## ADDED Requirements

### Requirement: The end of a sign-in ends the apps opened from it
When a sign-in ends because the user signs out, because the user or an administrator ends it, or because the limit of concurrent sessions evicts it, the sessions of all apps and devices that were approved in it SHALL end in the same write. An app that is being opened at that moment SHALL get no usable token. Ending the session of one app SHALL end only that session. When a session cannot be ended, the request SHALL answer with an error, and a retry SHALL end what is left.

When the same user signs in again in a browser that still holds a live session, the new sign-in SHALL replace the old one, and the app sessions opened from the old one SHALL belong to the new one. When another user signs in, the old sign-in SHALL end with its apps.

An idle or an absolute timeout ends each session by its own deadlines.

#### Scenario: An administrator ends a sign-in
- **WHEN** an administrator ends the browser session of a user who opened two apps from it
- **THEN** the refresh tokens of both apps are refused

#### Scenario: One app is ended
- **WHEN** a user ends the session of one app
- **THEN** the browser session and the other apps stay valid

#### Scenario: The user confirms a sign-in
- **WHEN** a user opened an app and signs in again in the same browser
- **THEN** the app stays signed in
- **AND** a later sign-out ends it

#### Scenario: Another user signs in
- **WHEN** another user signs in in the same browser
- **THEN** the apps that the first user opened from it are signed out
