## MODIFIED Requirements

### Requirement: A browser request refused at code issuance goes back to the app
When the browser authorization flow refuses a request at code issuance because of the request itself, the server SHALL redirect to the client's registered redirect URI with `error=invalid_request`, an `error_description` that names the reason, the `state` and the `iss`. When the client is not registered for the `authorization_code` grant, the error SHALL be `unauthorized_client` (RFC 6749 §4.1.2.1). When the server cannot store or read what it needs because the disk is full or the cluster is unavailable, the answer SHALL be a `503` page that asks to try again. Approving the consent page with no scope selected SHALL answer `access_denied` and SHALL store no consent.

#### Scenario: A nonce is used again
- **WHEN** a signed-in user opens an authorization URL whose `nonce` already produced a code
- **THEN** the request is not refused, and the app receives a new code

#### Scenario: A method is missing
- **WHEN** a signed-in user opens an authorization URL that has `code_challenge` and no `code_challenge_method`
- **THEN** the app receives `error=invalid_request` with its `state`, and a description that names `code_challenge_method`

#### Scenario: An app without the code grant
- **WHEN** a signed-in user opens an authorization URL of a client whose `grant_types` lack `authorization_code`
- **THEN** the app receives `error=unauthorized_client` with its `state`

#### Scenario: The disk is full
- **WHEN** a signed-in user opens a valid authorization URL and the server's disk is full
- **THEN** the answer is a `503` page

#### Scenario: No scope is selected
- **WHEN** the user approves the consent page with no scope selected
- **THEN** the app receives `error=access_denied` and no consent is stored
