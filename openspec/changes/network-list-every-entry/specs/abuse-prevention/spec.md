## MODIFIED Requirements

### Requirement: A-9 Tenant CIDR allow and deny lists
Each realm SHALL be able to declare IPv4 and IPv6 CIDR `allow` and `deny` lists under `realms.<name>.security.cidr_policy`, and every public authentication request SHALL be checked against them. The check SHALL run before the request changes anything, on every sign-in, sign-up, e-mail verification, invitation, magic-link and password-recovery page, on every pending second-factor and required-action page, and on the passkey and magic-link sign-in API. It SHALL use the address of the browser that signs in; the back-channel call that exchanges a code for tokens SHALL NOT be checked. Evaluation SHALL be deny first, then allow: a source IP that matches any `deny` entry SHALL be refused, even when it is also inside the `allow` list; otherwise a non-empty `allow` list SHALL refuse every IP it does not contain; otherwise the request SHALL be allowed. When both lists are empty the realm SHALL have no network restriction (fail-open), so a missing policy never locks operators out. In a realm with a list, a request whose client address cannot be read SHALL be refused.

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
