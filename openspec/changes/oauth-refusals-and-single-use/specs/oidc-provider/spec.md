## ADDED Requirements

### Requirement: A browser request refused at code issuance goes back to the app
When the browser authorization flow refuses a request at code issuance because of the request itself, the server SHALL redirect to the client's registered redirect URI with `error=invalid_request`, the `state` and the `iss`. Approving the consent page with no scope selected SHALL answer `access_denied` and SHALL store no consent.

#### Scenario: A nonce is used again
- **WHEN** a signed-in user opens an authorization URL whose `nonce` already produced a code
- **THEN** the app receives `error=invalid_request` with its `state`

#### Scenario: No scope is selected
- **WHEN** the user approves the consent page with no scope selected
- **THEN** the app receives `error=access_denied` and no consent is stored

### Requirement: A consent decision goes only to a current redirect URI
Before the server sends a decision on the consent page to the app, it SHALL check that the client is active and still has the redirect URI. When it does not, the server SHALL show an error page and SHALL NOT redirect.

#### Scenario: The redirect URI was removed while the page was open
- **WHEN** an administrator removes the redirect URI and the user then presses Deny
- **THEN** the server answers `400` and does not redirect
