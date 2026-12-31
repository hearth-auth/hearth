## MODIFIED Requirements

### Requirement: Baseline login, token and admin rate limits
The server SHALL limit failed logins per source IP in a sliding window, SHALL lock an account after consecutive failed logins, SHALL limit token-endpoint requests with `429` and `Retry-After`, and SHALL limit admin-API requests per admin user. The limits SHALL be configured under `security.rate_limiting`: `login_per_ip.max_attempts` (default 10) in `login_per_ip.window_seconds` (default 60); `login_per_account.max_failures` (default 5) with `login_per_account.lockout_seconds` (default 300); `token_per_minute` (default 200); `admin_per_minute` (default 100). Magic-link requests SHALL be limited per IP and per account, and SHALL answer `202` whether or not the address exists, also over the limit per account, and `429` over the limit per IP. Five wrong second-factor codes in a row SHALL lock the second factor for 5 minutes from the last guess. A JSON `429` of the per-IP login, token and admin limits SHALL carry a `limiter` field that names it (`login_ip`, `token`, `admin`); SCIM answers in its own error form.

#### Scenario: Sustained credential guessing
- **WHEN** one IP keeps submitting wrong passwords past `login_per_ip.max_attempts`
- **THEN** further attempts from that IP are refused before the password is checked

#### Scenario: Excessive magic-link requests
- **WHEN** a client keeps requesting magic links for the same email
- **THEN** further requests are throttled, and the response does not reveal whether the address exists

#### Scenario: Excessive admin requests
- **WHEN** one admin sends more than `admin_per_minute` admin-API requests in a minute
- **THEN** the excess requests receive `429` with `limiter` `admin`

## ADDED Requirements

### Requirement: The token-endpoint limit cannot be spent for someone else
The `token_per_minute` limit SHALL count a request that a confidential client completes against that client, from every address. It SHALL count every other request against its source address: a public client, failed client authentication, an unknown client and a failed grant. A request SHALL be refused before client authentication when either its address or the confidential client it names has reached the limit. A request that names a confidential client SHALL hold a place in the limit of that client until it is answered or its connection ends, so that simultaneous requests cannot exceed the limit. Pushed authorization requests SHALL have a separate limit of the same size.

#### Scenario: A stranger names a client
- **WHEN** one address sends more than `token_per_minute` requests that name a confidential client without its credentials
- **THEN** further requests from that address receive `429`
- **AND** the client itself is still served from another address

#### Scenario: Made-up clients
- **WHEN** one address sends more than `token_per_minute` requests, each naming another unknown client
- **THEN** the excess requests receive `429`

### Requirement: The end of a lockout
When a password lockout ends, its failure count SHALL start again from zero, and a new password SHALL end it. When a second-factor lockout ends, the count SHALL stay: the next wrong code SHALL lock again, and only a right code or an administrator SHALL clear the count. An administrator SHALL be able to end both lockouts by setting the user's status to active through the admin API. The per-IP login limit SHALL count only failures inside its window.

#### Scenario: One wrong password after the lockout
- **WHEN** a lockout has ended and one wrong password follows
- **THEN** the right password is accepted next

#### Scenario: One wrong code after the lockout
- **WHEN** a second-factor lockout has ended and one wrong code follows
- **THEN** the second factor is locked again

#### Scenario: Password reset while locked
- **WHEN** a locked user completes a password reset
- **THEN** the new password is accepted at once

#### Scenario: Slow failures from one address
- **WHEN** one address fails to sign in once every 10 seconds, with a limit of 10 failures in 60 seconds
- **THEN** the address is not blocked
