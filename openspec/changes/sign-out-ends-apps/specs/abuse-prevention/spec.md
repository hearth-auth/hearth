## ADDED Requirements

### Requirement: The end of a sign-in ends the apps opened from it
When a sign-in ends because the user signs out, because the user or an administrator ends it, or because the limit of concurrent sessions evicts it, the sessions of all apps and devices that were approved in it SHALL end in the same write. An app that is being opened at that moment SHALL get no usable token. Ending the session of one app SHALL end only that session. When a session cannot be ended, the request SHALL answer with an error, and a retry SHALL end what is left.

An idle or an absolute timeout ends each session by its own deadlines.

#### Scenario: An administrator ends a sign-in
- **WHEN** an administrator ends the browser session of a user who opened two apps from it
- **THEN** the refresh tokens of both apps are refused

#### Scenario: One app is ended
- **WHEN** a user ends the session of one app
- **THEN** the browser session and the other apps stay valid

### Requirement: A new sign-in replaces the one in the same browser
When the same user signs in again in a browser that still holds a live session, the new sign-in SHALL replace the old one, and the app sessions opened from the old one SHALL belong to the new one. When another user signs in, or the same person signs in to another realm, the old sign-in SHALL end with its apps. The old sign-in SHALL stay as it is until all steps of the new one are done, required actions included.

When an app needs a sign-in with a second factor, Hearth SHALL end the browser session, so that the next request asks for a sign-in, and SHALL keep the other apps signed in.

#### Scenario: The user confirms a sign-in
- **WHEN** a user opened an app and signs in again in the same browser
- **THEN** the app stays signed in
- **AND** a later sign-out ends it

#### Scenario: Another user signs in
- **WHEN** another user signs in in the same browser
- **THEN** the apps that the first user opened from it are signed out

#### Scenario: A sign-in that is not finished
- **WHEN** a user who is signed in starts another sign-in in the same browser and has not yet done its required action
- **THEN** the old sign-in and its apps stay signed in

#### Scenario: An app needs a second factor
- **WHEN** a user who signed in without a second factor opens an app that needs one
- **THEN** the browser session ends, and the apps opened from it stay signed in
