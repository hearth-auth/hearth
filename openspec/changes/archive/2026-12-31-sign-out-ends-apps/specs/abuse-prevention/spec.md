## ADDED Requirements

### Requirement: The end of a sign-in ends the apps opened from it
When a sign-in ends because the user signs out, because the user or an administrator ends it, or because the limit of concurrent sessions evicts it, the sessions of all apps and devices that were approved in it SHALL end in the same write. Two cases take more than one write: more than 500 sessions, and sessions that open during each of the first attempts. An app that is being opened at that moment SHALL get no usable token. Ending the session of one app SHALL end only that session. When a session cannot be ended, the request SHALL answer with an error, and a retry SHALL end what is left.

An idle or an absolute timeout ends each session by its own deadlines.

#### Scenario: An administrator ends a sign-in
- **WHEN** an administrator ends the browser session of a user who opened two apps from it
- **THEN** the refresh tokens of both apps are refused

#### Scenario: One app is ended
- **WHEN** a user ends the session of one app
- **THEN** the browser session and the other apps stay valid

#### Scenario: The sign-out cannot be stored
- **WHEN** a user signs out and the write fails
- **THEN** the page answers with an error, the browser keeps its session cookie, and a second sign-out ends the session and its apps

### Requirement: A new sign-in replaces the one in the same browser
When the same user signs in again in a browser that still holds a live session, the new sign-in SHALL replace the old one, and the app sessions opened from the old one SHALL belong to the new one. When another user signs in, or the same person signs in to another realm, the old sign-in SHALL end with its apps. The old sign-in SHALL stay as it is until all steps of the new one are done, required actions included.

This SHALL also hold when the old sign-in has run out but an app opened from it is still signed in, and when the browser sends a sign-in that another one has already replaced: the sign-in that is current in that browser then takes its place. A new sign-in SHALL close a required action that is still open in the same browser.

When an app or a device approval needs a second factor that the user holds and the realm offers, and the sign-in did not prove it, Hearth SHALL end the browser session, so that the next request asks for a sign-in, and SHALL keep the other apps signed in. A request with `prompt=none` SHALL leave the browser session as it is.

#### Scenario: The user confirms a sign-in
- **WHEN** a user opened an app and signs in again in the same browser
- **THEN** the app stays signed in
- **AND** a later sign-out ends it

#### Scenario: Another user signs in
- **WHEN** another user signs in in the same browser
- **THEN** the apps that the first user opened from it are signed out

#### Scenario: The sign-in ran out before the app
- **WHEN** a sign-in has run out, an app opened from it is still signed in, and another user signs in in the same browser
- **THEN** the app is signed out

#### Scenario: The sign-in page is sent twice
- **WHEN** a browser sends the sign-in page twice with the same old sign-in, and the user signs out afterwards
- **THEN** the apps of the old sign-in are signed out

#### Scenario: A required action in another tab
- **WHEN** one user has a required action open in one tab and another user signs in in a second tab
- **THEN** the first tab signs nobody in, and the browser stays with the second user

#### Scenario: A sign-in that is not finished
- **WHEN** a user who is signed in starts another sign-in in the same browser and has not yet done its required action
- **THEN** the old sign-in and its apps stay signed in

#### Scenario: An app needs a second factor
- **WHEN** a user who holds a second factor signed in without it and opens an app that needs one
- **THEN** the browser session ends, and the apps opened from it stay signed in
