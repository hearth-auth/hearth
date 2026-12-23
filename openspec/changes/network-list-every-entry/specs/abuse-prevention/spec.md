## MODIFIED Requirements

### Requirement: Abuse guards are opt-in and run before password hashing
The guards listed below, except A-12 and A-53, SHALL be off by default. A-12 SHALL always be on for `POST /ui/device`. A-53 SHALL be on unless `security.device_cookies.enabled` is `false`. A disabled guard SHALL be constructed in its no-op form and SHALL allow every request, so upgrading changes no behaviour until an operator enables a guard. The login-form guards SHALL run before a permit is taken from the Argon2 admission gate, so rejected traffic consumes no hashing capacity. Every refusal by a login-form guard SHALL render the one generic sign-in failure page, so no guard is an account-enumeration oracle. A-9 is no login-form guard: it SHALL answer `403` before any account is looked up, the same for every address with or without an account. One exception applies: when a CAPTCHA provider is configured, a caller that A-3, A-16 or A-54 challenges SHALL see the login page again with the provider's widget (see A-16). That page SHALL be the same whether or not the submitted address has an account.

| Guard | Where it is consulted |
|-------|-----------------------|
| A-3 distributed-attack detector | login form, before the admission gate; `POST /v1/{realm}/auth/magic-link` |
| A-9 tenant CIDR policy | every public authentication request, before anything else (see A-9) |
| A-16 CAPTCHA challenge state | login form, before the admission gate; `POST /v1/{realm}/auth/magic-link`; passkey sign-in completion (`POST /webauthn/auth/complete` and the login page's `POST .../login/passkey-complete`) |
| A-53 device cookies | login form, before the admission gate (classifies the attempt as trusted or untrusted); every completed sign-in on the hosted pages (issues the cookie) |
| A-54 challenge under KDF pressure | login form, before the admission gate |
| A-4 outbound volume shield | self-service verification and password-reset sends |
| A-50 cross-realm aggregation cap | self-service verification and password-reset sends |
| A-12 adaptive backoff | `POST /ui/device` approval guard |

#### Scenario: No guard is configured
- **WHEN** `hearth.yaml` enables none of the guards above
- **THEN** login, registration and outbound mail behave exactly as they do without the guards, except that A-53 issues and checks device cookies

#### Scenario: A guard refuses a login
- **WHEN** a login-form guard refuses a sign-in attempt, and no CAPTCHA provider is configured
- **THEN** the response is the same generic sign-in failure page that a wrong password gets
- **AND** no Argon2 work is done for the attempt

#### Scenario: A challenged login sees the widget when a provider is configured
- **WHEN** a CAPTCHA provider is configured and A-3, A-16 or A-54 challenges a login-form attempt
- **THEN** the response is the login page with the provider's widget at `<!-- captcha-widget-slot -->`
- **AND** the page is the same for an address with an account and for one without
- **AND** no Argon2 work is done for the attempt

### Requirement: A-9 Tenant CIDR allow and deny lists
Each realm SHALL be able to declare IPv4 and IPv6 CIDR `allow` and `deny` lists under `realms.<name>.security.cidr_policy`, and every public authentication request SHALL be checked against them. The check SHALL run before the request changes anything, on every sign-in, sign-up, e-mail verification, invitation, magic-link and password-recovery page, on every pending second-factor and required-action page, on every page of a sign-in through an outside provider before a user, a link or a ticket is touched, and on the passkey and magic-link sign-in API. A refused request SHALL get `403` and SHALL leave a `login_failed` audit event with the reason `network_policy` and the address. These events SHALL have a limit of their own, so that they never displace the record of a failed sign-in. The check SHALL use the address of the browser that signs in; the server of an app (code exchange, refresh, client credentials, token exchange), the admin API and SCIM SHALL NOT be checked by their own address.

Every use of a web session SHALL be checked: from a refused address the session SHALL end and the answer SHALL be `403`, or `login_required` for a silent authorization request that is neither signed nor pushed. The audit event SHALL name the session that ended, and a session that has already ended SHALL write no further event. An app or device session SHALL keep the address of the browser that approved it, and each refresh SHALL check that address against the current list; when the list refuses it, or a realm has a list and the session holds no address, the session SHALL end and the refresh SHALL fail with `invalid_grant`. Evaluation SHALL be deny first, then allow: a source IP that matches any `deny` entry SHALL be refused, even when it is also inside the `allow` list; otherwise a non-empty `allow` list SHALL refuse every IP it does not contain; otherwise the request SHALL be allowed. When both lists are empty the realm SHALL have no network restriction (fail-open), so a missing policy never locks operators out. In a realm with a list, a request whose client address cannot be read SHALL be refused; this includes a request from a trusted proxy that forwards no client address. The limit on sign-in attempts per address SHALL count such a request under the address of the connection, in every realm.

#### Scenario: A deny exception inside an allowed range
- **WHEN** a realm allows `10.0.0.0/8` and denies `10.1.2.3/32`, and a login arrives from `10.1.2.3`
- **THEN** the login is refused

#### Scenario: Strict allowlist
- **WHEN** a realm allows only `10.0.0.0/8` and a login arrives from `203.0.113.5`
- **THEN** the login is refused

#### Scenario: No policy
- **WHEN** a realm declares no `cidr_policy`
- **THEN** logins from every address proceed to authentication

#### Scenario: A mailed link is opened from a refused address
- **WHEN** a password-reset link is submitted from an address the realm refuses
- **THEN** the answer is `403`, the password is unchanged, and the link still works from an allowed address

#### Scenario: The address cannot be read
- **WHEN** a trusted proxy forwards an `X-Forwarded-For` value that is not an address, to a realm with a list
- **THEN** the request is refused, even when the list allows the proxy's own address

#### Scenario: The address cannot be read in a realm without a list
- **WHEN** a trusted proxy forwards an `X-Forwarded-For` value that is not an address, and wrong sign-ins follow each other
- **THEN** the limit per address stops them, counted for the proxy's address

#### Scenario: A signed-in user moves to a refused address
- **WHEN** a browser with a live session opens a page from an address the realm refuses
- **THEN** the answer is `403` and the session has ended

#### Scenario: The list becomes stricter
- **WHEN** an app refreshes its tokens after the list stopped allowing the browser that approved the sign-in
- **THEN** the refresh fails with `invalid_grant` and the session has ended, whatever the address of the app's server

#### Scenario: An outside sign-in comes back at a refused address
- **WHEN** an identity provider sends the browser back from an address the realm refuses
- **THEN** no user is created, no account is linked, and the answer is `403`
