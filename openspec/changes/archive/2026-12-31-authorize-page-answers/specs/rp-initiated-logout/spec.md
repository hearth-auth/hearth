## ADDED Requirements

### Requirement: A front-channel page with nowhere to go says signed out
When the front-channel logout page is served and no `post_logout_redirect_uri` survives validation, the page SHALL tell the user that they are signed out. It SHALL work without a script.

#### Scenario: No address to go to
- **WHEN** a user with a session at a client that registered a front-channel logout URI logs out without `post_logout_redirect_uri`
- **THEN** the page has the hidden frame and says "You are signed out"

### Requirement: A sign-out that failed is reported
When a user signs out in the Hearth UI and the session cannot be ended, the answer SHALL be an error page and SHALL leave the browser's cookies as they are, so that the user can sign out again.

#### Scenario: The store does not answer
- **WHEN** a user signs out in the Hearth UI while no write is possible
- **THEN** the answer is an error page with no `Set-Cookie`
- **AND** the same form works when writes are possible again
