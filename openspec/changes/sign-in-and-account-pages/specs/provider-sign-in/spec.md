## ADDED Requirements

### Requirement: A demanded new sign-in reaches the provider
When an authorization request with `prompt=login` or `max_age` waits for the sign-in, the server SHALL ask the provider for a new sign-in. It SHALL also ask when Hearth itself needs a new sign-in: when the browser holds a session of the realm whose sign-in is no longer recent and the person goes to a page of the console or the account, and when an app requires a second factor that the person has still to set up.

- For OIDC it SHALL send `max_age`, and `prompt=login` when no earlier sign-in will do. For SAML it SHALL send `ForceAuthn="true"`. For Google it SHALL ask for the account chooser, and for `auth_time` when the app made the demand. Apple has no such parameter, so the server only checks the answer.
- It SHALL refuse an answer whose `auth_time` or `AuthnInstant` is older than the request allows, with the connector's clock leeway. It SHALL use the same leeway when it decides whether that sign-in is recent enough for a protected change.
- For a demand of the app, it SHALL refuse an answer without that time too, and SHALL refuse a provider that can never give it before the browser leaves.
- The login page SHALL say so.
- The server SHALL hold the demand against the session when the authorization request goes on, so that a sign-in begun without the demand does not meet it.

#### Scenario: An old session at the provider
- **WHEN** an app sends `max_age=60`, and the provider answers with an `auth_time` two hours old
- **THEN** no session is made, and the login page says that the provider did not confirm a new sign-in

#### Scenario: A set-up needs a new sign-in
- **WHEN** an app requires a second factor, the person has none, and the provider's sign-in is 30 minutes old
- **THEN** the next sign-in asks the provider for a new one, and after it the person sets up the factor
- **AND** if the provider answers with the old time again, the login page says that it did not confirm a new sign-in

#### Scenario: GitHub
- **WHEN** an app sends `prompt=login` and the user picks a GitHub provider
- **THEN** the browser stays at the login page, which says that this provider cannot confirm a new sign-in

#### Scenario: The demand is left out
- **WHEN** a user starts the provider sign-in by hand without the waiting request, and then opens the authorization request with `prompt=login`
- **THEN** no code is issued before a sign-in that the provider confirms as new

### Requirement: An account without an address
If a provider sends no usable address, the server SHALL make up one that receives no mail. The server SHALL NOT put it in a claim of a token or of `/userinfo`, and the account pages SHALL NOT show it as the user's address or offer to send mail to it.

#### Scenario: Tokens of a user without an address
- **WHEN** an app with the scope `email` exchanges the code of such a user
- **THEN** the ID token and `/userinfo` hold no `email` and no `email_verified`

## MODIFIED Requirements

### Requirement: A sign-in that does not finish
When the provider refuses, the user cancels, or the answer cannot be used, the server SHALL send the browser to the login page of the same realm, and the page SHALL say what happened. This includes a SAML response that fails its checks. The page SHALL show only its own texts, never text from the URL. If the request that began the sign-in is known, the login page SHALL keep the place where the user was going, and only a local address SHALL be kept. When a SAML response fails its checks, or a SAML address cannot start or match a sign-in, a caller that does not accept `text/html` SHALL get the JSON error of `saml-sp-profile` instead, with the same audit event and log line. Two answers are different: a first sign-in that the realm's registration policy does not admit, or whose verified address is still reserved after a deletion, is refused with `403`, and an OIDC callback with neither `code` nor `error`, in the browser that started the sign-in, is refused with `400`.

#### Scenario: The user cancels
- **WHEN** the provider answers that the user cancelled, over OIDC or SAML
- **THEN** the realm's login page shows a message and still knows where the user was going

#### Scenario: A SAML answer fails its checks in a browser
- **WHEN** a browser posts a SAML response with a wrong signature, for a sign-in that began in it
- **THEN** it is sent to the realm's login page, which says that the sign-in did not finish and still knows the app
- **AND** the audit log holds `saml_login_failed` with the reason `signature`

#### Scenario: The same answer from a program
- **WHEN** a caller that accepts only `application/json` posts that response
- **THEN** it gets `HEARTH_SAML_INVALID`

### Requirement: Confirming a link
In `confirm` mode the server SHALL link the outside identity only after the user proves that the local account is theirs, with the strongest proof that the account has (see `mfa-policy`), or with the link mailed to an active account that has no password, no TOTP and no passkey. A session of that account SHALL count only if it began after the link was offered. A form that carries no proof, a refused proof and a wrong password SHALL NOT use up the offer: the page SHALL take another try, within the usual limit of wrong passwords for the account, and SHALL say what was wrong when a proof was refused. In `auto` mode the server SHALL ask in the same way when the local account holds an administrative permission in the realm, or is owner or administrator of an organization. In both modes, an account that still waits for its first proof of the address SHALL be joined without the question when the provider verified the address, an administrator's account included. It SHALL get no session before the person opens the mailed link. A magic link SHALL lead back to the confirm page while a link waits for that account.

#### Scenario: An account without a password
- **WHEN** the local account has no password
- **THEN** the page asks for no password and offers a sign-in to the account, and after it the link can be made

#### Scenario: A mistyped password
- **WHEN** the user sends a wrong password on the confirm page and then the right one
- **THEN** the first answer is the same page with a message, and the second makes the link and goes on to the app

#### Scenario: An older session, or another user's
- **WHEN** the session began before the link was offered, or belongs to another account
- **THEN** no link is made
