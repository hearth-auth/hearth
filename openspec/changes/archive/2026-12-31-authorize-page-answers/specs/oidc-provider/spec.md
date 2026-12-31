## MODIFIED Requirements

### Requirement: A browser request refused at code issuance goes back to the app
When the browser authorization flow refuses a request at code issuance because of the request itself, the server SHALL redirect to the client's registered redirect URI with `error=invalid_request`, an `error_description` that names the reason, the `state` and the `iss`. Approving the consent page with no scope selected SHALL answer `access_denied` and SHALL store no consent.

#### Scenario: A nonce is used again
- **WHEN** a signed-in user opens an authorization URL whose `nonce` already produced a code
- **THEN** the request is not refused, and the app receives a new code

#### Scenario: A method is missing
- **WHEN** a signed-in user opens an authorization URL that has `code_challenge` and no `code_challenge_method`
- **THEN** the app receives `error=invalid_request` with its `state`, and a description that names `code_challenge_method`

#### Scenario: No scope is selected
- **WHEN** the user approves the consent page with no scope selected
- **THEN** the app receives `error=access_denied` and no consent is stored

### Requirement: A request can demand a fresh sign-in
A browser authorization request with `prompt=login` or `prompt=select_account`, or with a `max_age` (seconds) less than the time since the session's last completed interactive sign-in, SHALL make the user sign in again before a code is issued (OIDC Core §3.1.2.1). The sign-in page is where a user picks another account. With `prompt=none` the request SHALL get `login_required` instead. A `max_age` that is not a non-negative integer SHALL get `invalid_request`. The forced sign-in SHALL be a normal sign-in: a new session, and the old one revoked.

#### Scenario: prompt=login on a live session
- **WHEN** a signed-in browser sends an authorization request with `prompt=login`
- **THEN** the response is a redirect to the realm's sign-in page, and no code is issued
- **AND** after the user signs in, the request issues a code from a new session

#### Scenario: prompt=select_account on a live session
- **WHEN** a signed-in browser sends an authorization request with `prompt=select_account`
- **THEN** the response is a redirect to the realm's sign-in page, and no code is issued

#### Scenario: max_age older than the session's sign-in
- **WHEN** a signed-in browser sends an authorization request with `max_age=0`
- **THEN** the response is a redirect to the realm's sign-in page

#### Scenario: A silent request that needs a sign-in
- **WHEN** a signed-in browser sends an authorization request with `prompt=none` and `max_age=0`
- **THEN** the client gets `error=login_required` with its `state`, and no code

## ADDED Requirements

### Requirement: The nonce belongs to the app
Hearth SHALL put the `nonce` of an authorization request in the ID token unchanged, and SHALL NOT refuse a `nonce` that was sent before: the app compares it (OIDC Core §3.1.2.1, §3.1.3.7). An authorization code SHALL still work once.

#### Scenario: A sign-in link is opened twice
- **WHEN** a signed-in user opens the same authorization URL twice, and it has a `nonce`
- **THEN** the app receives a new code each time

### Requirement: The sign-in page gets the login hint
When an authorization request with a `login_hint` sends the browser to the sign-in page, the address of that page SHALL carry the `login_hint`. This SHALL hold for plain, pushed and signed requests. A hint outside a signed request SHALL be ignored. When Hearth does not know the realm yet, the hint stays in the request inside `return_to`, and the sign-in page fills in the address from there.

#### Scenario: A signed-out user
- **WHEN** a signed-out browser sends an authorization request with `login_hint=ada@example.com`
- **THEN** the address of the sign-in page has `login_hint=ada@example.com`

### Requirement: prompt=consent shows the consent page
A browser authorization request with `prompt=consent` SHALL show the consent page, also when consent is recorded and also for a first-party client (OIDC Core §3.1.2.1). For a first-party client Hearth SHALL NOT store the decision. A request that named a permission SHALL stay limited to the permissions that it named, whatever the user ticks. Discovery SHALL advertise `prompt_values_supported: ["none", "login", "consent", "select_account"]`.

#### Scenario: A first-party app asks for consent
- **WHEN** a signed-in user opens an authorization request of a first-party client with `prompt=consent`
- **THEN** the consent page is shown
- **AND** approving it gives the app a code and stores no consent

#### Scenario: The user unticks the only permission
- **WHEN** a first-party app asks for `openid docs.view` with `prompt=consent`, and the user approves only `openid`
- **THEN** the token holds no permission

### Requirement: A wrong response type goes back to the app
When a browser authorization request, plain or signed, names a known client and one of its redirect URIs, and its `response_type` is not `code`, the server SHALL redirect to that URI with `error=unsupported_response_type`, or with `error=invalid_request` when it is missing (RFC 6749 §4.1.2.1). The server SHALL check the client and the redirect URI first. When either is wrong it SHALL show an error page with status `400` and SHALL NOT redirect.

#### Scenario: An unsupported type
- **WHEN** a browser sends an authorization request with `response_type=token` and a registered redirect URI
- **THEN** the app receives `error=unsupported_response_type` with its `state`

#### Scenario: An unregistered redirect URI
- **WHEN** a browser sends the same request with an unregistered redirect URI
- **THEN** the answer is an error page with status `400` and no redirect

### Requirement: A device sign-in can start from one link
The device authorization answer SHALL carry `verification_uri_complete`: the `verification_uri` with the `user_code` in the query (RFC 8628 §3.2). The device page SHALL fill in the code from that link, also when the user signs in first. Opening the link SHALL NOT approve anything: the user goes on to the page that shows the application and the code, and decides there. The page SHALL ignore case, spaces and punctuation in a code (RFC 8628 §6.1).

#### Scenario: A signed-out user opens the link
- **WHEN** a signed-out user opens `verification_uri_complete` and signs in
- **THEN** the device page shows the code in its field, and the device still waits

#### Scenario: A code typed with a dash
- **WHEN** a user enters the code `ABCDEFGH` as `abcd-efgh`
- **THEN** the page shows the application that asks
