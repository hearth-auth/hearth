## ADDED Requirements

### Requirement: Registrations from one address are limited per hour
Each server SHALL accept at most `security.rate_limiting.registration_per_hour` registrations (default 10) from one source address (IPv6 per /64) in any hour, over all realms. Each form that the server takes up SHALL count, also one for an address that has an account and one whose password is then refused as leaked. `0` SHALL disable this limit and SHALL log a warning at the start. The limit of three registrations per hour for one mail address SHALL stay in force.

#### Scenario: The eleventh registration in an hour
- **WHEN** one address has registered ten times within the last hour and registers again
- **THEN** the server refuses with `429`

#### Scenario: A steady trickle
- **WHEN** one address registers once every 50 minutes
- **THEN** each registration is accepted

### Requirement: A verification mail that was not sent does not count
When the transport refuses a verification mail, the server SHALL NOT count it against the hourly limit of the verification mails that a sign-in sends. The next sign-in with the right password SHALL send a new mail. The registration form itself SHALL still count.

#### Scenario: The mail server is down during a registration
- **WHEN** the mail of a registration could not be sent, and the person signs in with the right password after the mail server is back
- **THEN** a new verification mail is sent

### Requirement: Registration in a realm without passwords
In a realm whose `allowed_auth_methods` has no `password`, the registration page SHALL ask for no password, and registration SHALL NOT store one, also when the request carries one. After the address is verified, the person SHALL sign in with a magic link where `magic_link` is allowed. Where the realm allows `passkey` and neither `password` nor `magic_link`, the server SHALL lead the person from the verification to the set-up of a passkey. In a realm with open registration, a person who left that page SHALL get a new verification mail by registering again, with the same answer on the page as for every address. This is an exception to "A waiting user can get a new verification link". In an invite-only realm the code is spent, and an administrator SHALL be able to send the person a new mail. An account that is linked to an outside provider SHALL NOT be opened in this way.

#### Scenario: Only mail links are allowed
- **WHEN** a person registers and verifies the address
- **THEN** no password credential exists, and a magic link signs the person in

#### Scenario: Only passkeys are allowed
- **WHEN** a person registers and confirms the verification link
- **THEN** the server shows the set-up of a passkey

#### Scenario: A request carries a password anyway
- **WHEN** a registration request in such a realm has a password
- **THEN** the password is not stored

### Requirement: Registration is not offered when it cannot succeed
In a realm with a required user attribute that does not have `ask_user`, no page SHALL offer registration, and the registration page SHALL say why it is closed. `hearth config validate` and the server start SHALL warn when such a realm has a registration policy other than `disabled`. When a first sign-in with a magic link cannot create the account for this reason, the page SHALL say so.

#### Scenario: A required attribute and an open registration
- **WHEN** a realm has `registration.mode: open` and a required user attribute without `ask_user`
- **THEN** the sign-in page has no "Create account", and `hearth config validate` prints a warning that names the realm

## MODIFIED Requirements

### Requirement: A-8 Admin abuse dashboard
`GET /ui/admin/realms/{realm}/abuse` SHALL render a server-side security monitor with counters over a rolling 24-hour window, a table of the top 10 failing IPs and the 50 newest security events, newest first. Each counter SHALL count every event of its action in the window, up to 100,000; above that the page SHALL say "more than" with that number, and SHALL say that the IP table covers the first 100,000 events of each action. Events whose metadata carries an `"ip"` key SHALL be aggregated into the top-IP table. The page SHALL read the counted events in pages and SHALL NOT hold them all in memory. A query failure SHALL degrade to the counters read so far with status `200` and a message that the numbers are not complete, so an audit-engine outage never blocks operator access to the admin UI.

| Counter | Audit action |
|---------|--------------|
| Login failures | `LoginFailed` |
| Accounts locked | `LoginLocked` |
| Rate-limit hits | `IpLoginLimitExceeded` |
| Compromised-password rejections | `PasswordCompromisedRejected` |
| Abuse detections | `AbuseDetected` |

#### Scenario: An operator opens the page
- **WHEN** an operator opens the abuse page after a burst of failed logins
- **THEN** the login-failure counter and the top failing IPs reflect the last 24 hours

#### Scenario: A long attack
- **WHEN** the window holds 220 failed logins from one address and then 230 from another
- **THEN** the counter says 450, the second address is first in the table with 230, and the recent events are the newest ones, from the second address

#### Scenario: The audit query fails
- **WHEN** the audit query behind the page fails
- **THEN** the page answers `200` with zero counters and says that the audit log could not be read

### Requirement: A-13 WebAuthn attestation policy
Each realm SHALL be able to restrict WebAuthn registration with `realms.<name>.auth.webauthn_attestation.{allow_none,aaguid_allowlist,require_prf,require_large_blob}`, and the policy SHALL be enforced at registration time. `allow_none` SHALL default to `true`. A non-empty `aaguid_allowlist` SHALL accept only authenticators whose AAGUID it lists. `require_prf` and `require_large_blob` SHALL require the matching extension. An authenticator that fails an active control SHALL receive `403 Forbidden` with `attestation_policy_violation`, and no credential SHALL be stored. An absent policy SHALL accept every authenticator.

Where a realm sets `allow_none: false`, every registration SHALL ask the browser for `attestation: "direct"`; otherwise Hearth SHALL ask for `none`. Hearth SHALL accept the formats `none`, `packed` and `fido-u2f` and SHALL refuse every other one. With a certificate, the signature SHALL verify with the key of the leaf certificate, and an AAGUID in the certificate of a `packed` attestation SHALL be the AAGUID of the authenticator. A `fido-u2f` attestation SHALL have exactly one certificate and no AAGUID. Hearth does not check who issued the certificate, and the operator guide SHALL say so.

#### Scenario: AAGUID not in the allowlist
- **WHEN** a realm sets an `aaguid_allowlist` and an authenticator with an unlisted AAGUID registers
- **THEN** the registration is refused and no credential is stored

#### Scenario: `none` attestation refused
- **WHEN** a realm sets `allow_none: false` and an authenticator presents the `"none"` attestation format
- **THEN** the registration is refused

#### Scenario: Security key with a certificate
- **WHEN** a realm sets `allow_none: false`, and a user registers a security key that signs with the certificate of its maker
- **THEN** the passkey is registered

#### Scenario: Certificate of another model
- **WHEN** the certificate names another AAGUID than the authenticator
- **THEN** the registration is refused

#### Scenario: Signature by another key
- **WHEN** the signature does not verify with the leaf certificate
- **THEN** the registration is refused

#### Scenario: PRF is required when `require_prf` is set
- **WHEN** a realm sets `require_prf: true` and an authenticator reports the largeBlob extension but not PRF
- **THEN** the registration is refused and no credential is stored

### Requirement: A-20 Deleted-account email reservation
Deleting a user SHALL reserve the user's normalised email address in that realm for 90 days. Changing the address of a user, by the user, an operator or SCIM, SHALL reserve the old address for 90 days with the ID of that user. Deleting the user SHALL start the 90 days again for the former addresses that are still reserved for the user.

Creating a user and changing an address SHALL refuse a reserved address with `EmailReserved`, whose wire code SHALL be `HEARTH_DUPLICATE_EMAIL`, the same as `DuplicateEmail`, so a caller cannot tell "address in use" from "address reserved". There are four exceptions. The user whose ID the reservation holds SHALL be able to take the address back. A create with the SCIM provisioning token of the realm SHALL NOT be refused because of a reservation, because the directory decides who has the address. Accepting an invitation SHALL NOT be refused because of the reservation of a deleted account; it SHALL be refused while a living user holds the reservation as a former address, also when the 90 days are over. A self-registration without an invitation for a reserved address, and a change that a user asks for on the account page, SHALL change nothing and SHALL answer as for a free address.

An expired reservation SHALL be removed when the address is taken, and the operation SHALL proceed. The background cleanup SHALL delete an expired reservation without the ID of a user; one with an ID SHALL stay while that user exists. Re-registration after the cooldown SHALL create a wholly new identity with a new `UserId`; no membership, invitation, session or credential SHALL be inherited from the deleted account.

A start SHALL NOT create a user of `seed_users` while an existing user holds the reservation of that address, also when the 90 days are over. It SHALL log this once per start.

#### Scenario: Re-registration inside the cooldown
- **WHEN** an account is deleted and the same address registers itself 10 days later
- **THEN** the answer is the one for a free address, and no account is created

#### Scenario: An administrator creates the user inside the cooldown
- **WHEN** an account is deleted and an administrator creates a user with the same address 10 days later
- **THEN** the request fails with `HEARTH_DUPLICATE_EMAIL`

#### Scenario: A directory creates a user again
- **WHEN** a client with the realm's SCIM provisioning token deletes a user and then creates a user with the same address
- **THEN** the create succeeds with a new `UserId`
- **AND** nothing of the deleted account is inherited

#### Scenario: A deleted person is invited again
- **WHEN** an account is deleted, an administrator invites the same address 10 days later, and the person accepts
- **THEN** a new user with a new `UserId` is a member, and nothing of the deleted account is inherited

#### Scenario: The invited address was left by a living user
- **WHEN** a user changed the address, and somebody accepts an invitation to the old address
- **THEN** the server refuses

#### Scenario: Re-registration after the cooldown
- **WHEN** the same address registers 91 days later
- **THEN** a new user with a new `UserId` and no inherited memberships is created

#### Scenario: The cleanup runs after the cooldown
- **WHEN** the cleanup runs 91 days after an account was deleted, also on an almost full disk
- **THEN** no row holds the address of that account

#### Scenario: Reserved and in-use emails answer the same body
- **WHEN** one user create hits a reserved address and another hits an address in use
- **THEN** both responses have the same status and a byte-identical body

#### Scenario: The old address after a change
- **WHEN** a user changed the address, and another account asks for the old address within 90 days
- **THEN** it is refused, and the user who had it can change back to it

#### Scenario: A user of the file changed the address
- **WHEN** a user that `seed_users` created has changed the address, and the server starts again
- **THEN** no second account is created

### Requirement: A-40 Host allowlist and cross-origin isolation
The server SHALL reject a request whose `Host` header is not in `security.allowed_hosts` with `400 Bad Request`. When `security.allowed_hosts` is not set, the list SHALL default to the host of `oidc.issuer`; under `--dev` a loopback `Host` SHALL also be admitted. The comparison SHALL ignore the port. The liveness and readiness probes (`/healthz`, `/readyz`) SHALL be exempt from the check; every other route, including `/health` and `/metrics`, SHALL NOT be exempt. UI responses SHALL carry `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, and a `Permissions-Policy` that denies sensors and payment by default. A page that shows a logo from a configured remote address SHALL carry `Cross-Origin-Embedder-Policy: credentialless` instead, and its `img-src` SHALL admit exactly the origin of that address.

#### Scenario: DNS rebinding
- **WHEN** `security.allowed_hosts` is set and a request arrives with a `Host` outside it
- **THEN** the response is `400`

#### Scenario: UI security headers
- **WHEN** a browser loads a `/ui` page
- **THEN** the response carries COOP `same-origin`, COEP `require-corp` and a `Permissions-Policy` header

#### Scenario: A remote logo is configured
- **WHEN** `branding.logo_url` is `https://cdn.example.com/logo.svg` and a browser loads a `/ui` page
- **THEN** `img-src` is `'self' data: https://cdn.example.com`, and COEP is `credentialless`

#### Scenario: A client has a remote logo
- **WHEN** a client has a `client_logo_url` on another host
- **THEN** the consent page admits that origin in `img-src`, and a page that does not show the logo does not

#### Scenario: An unset host allowlist accepts only the issuer host
- **WHEN** `security.allowed_hosts` is not set, `oidc.issuer` is `https://hearth.example.com`, and a request arrives with `Host: evil.example`
- **THEN** the response is `400`
- **AND** a request with `Host: hearth.example.com:443` is admitted

#### Scenario: Probes skip the host check
- **WHEN** `security.allowed_hosts` is not set and a request for `/readyz` arrives with `Host: 10.0.0.7:8420`
- **THEN** the request is admitted
- **AND** the same request for `/metrics` is answered `400`

### Requirement: A-48 Federation state bound to the browser
Starting a federated login SHALL bind the opaque `state` to the starting browser, and the callback SHALL refuse a `state` presented without that binding (fail-closed, no fallback). At start the server SHALL draw a random `state` token (256 bits; 128 bits for a SAML `RelayState`), compute `HMAC-SHA256(cookie_secret, "fed-state-bind|" || state_token)`, and set it in a `hearth_fed_bind` cookie (on a secure request `__Host-hearth_fed_bind`) with `HttpOnly; Path=/; Max-Age=600` and a `SameSite` value chosen by how the IdP returns. A connector whose answer arrives as a cross-site POST, that is Apple and every SAML connector, SHALL get `SameSite=None; Secure`, because a `Lax` cookie is not sent on a cross-site POST. Any other connector SHALL get `SameSite=Lax; Secure` on a secure request and `SameSite=Lax` otherwise, because its callback is a top-level cross-origin navigation. The cookie SHALL carry only the MAC tag, never the `state` value. The HMAC key SHALL be the server-wide 32-byte `cookie_secret`, and the `"fed-state-bind|"` prefix SHALL separate this MAC from every other cookie MAC. The callback SHALL compare the MAC in constant time, and a missing or wrong cookie SHALL redirect with `303` to the realm's login page with `error=federation_failed`. For SAML the `state` is the `RelayState`, and the ACS SHALL send a browser with a missing or wrong cookie to the same page, and SHALL answer a caller that does not accept `text/html` with `400` and `HEARTH_SAML_INVALID`. One case differs: a portal message for a connector with `portal_sign_in` starts a new sign-in (`saml-sp-profile`). A refused request SHALL NOT use up the stored login state. The upstream redirect SHALL complete within the 10-minute cookie lifetime.

#### Scenario: The callback arrives without the cookie
- **WHEN** a browser that did not start the flow calls the callback with a valid `state` and code
- **THEN** it is redirected to `/ui/realms/{realm}/login?error=federation_failed` and no session is created

#### Scenario: A cookie from another flow
- **WHEN** the callback carries a `hearth_fed_bind` cookie computed for a different `state`
- **THEN** the callback is refused

#### Scenario: A forged MAC
- **WHEN** the cookie carries a MAC computed with a different secret
- **THEN** the callback is refused

#### Scenario: A SAML response arrives from another browser
- **WHEN** a browser that did not start the flow posts a valid SAML response with its `RelayState` to the ACS
- **THEN** the browser goes to the realm's login page, and the ACS sets no cookie and creates no session
- **AND** the browser that started the flow can still complete it
