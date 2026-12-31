# password-email Specification

## Purpose
How an administrator, through the admin API or the console, sends a user an email to set or reset a password.
## Requirements
### Requirement: An administrator sends a user a password email
`POST /admin/users/{id}/password-email` (`IdentityAdminService.SendPasswordEmail`) SHALL email the user a single-use link to choose a password, or to sign in where the realm does not allow passwords. The caller SHALL hold `hearth.users.admin` in the realm that `X-Realm-ID` names, and the sub-admin ceiling of `rbac-admin-api` SHALL apply to the target user. The email depends on the user:

| The user | Email | Link lifetime | Response `kind` |
|---|---|---|---|
| has no password, in a realm that allows `password` | `welcome`: the account is ready, set a password | `auth.token.set_password_token_ttl` (default 72 hours) | `PASSWORD_EMAIL_KIND_SETUP` |
| has a password, in a realm that allows `password` | `password_reset` | `auth.token.password_reset_token_ttl` (default 30 minutes) | `PASSWORD_EMAIL_KIND_RESET` |
| any user, in a realm that allows `magic_link` or `passkey` but not `password` | `welcome`: the account is ready, sign in | `auth.token.set_password_token_ttl` (default 72 hours) | `PASSWORD_EMAIL_KIND_SETUP` |

The link SHALL open the realm's reset page, or, in a realm without `password`, its page for sign-in links. A newer link, or a password set by any route, SHALL supersede it. The request SHALL count against the self-service reset limit for the user's address (3 requests in 15 minutes), and the outbound email caps (A-4, A-50) SHALL apply. Hearth SHALL answer:

| Case | Status |
|---|---|
| Email sent | `200` with `{"kind": ...}` |
| No such user in the realm | `404` |
| The realm allows neither `password` nor `magic_link` nor `passkey` | `409` |
| No email transport is configured | `503` |
| The reset limit or an outbound cap refuses | `429` |
| The email transport refuses the message | `502` |

#### Scenario: A user without a password
- **WHEN** an administrator calls `SendPasswordEmail` for a user created with no password
- **THEN** the response is `200` with `kind` `PASSWORD_EMAIL_KIND_SETUP`
- **AND** the user receives the `welcome` email, whose link still sets a password 24 hours later

#### Scenario: A user with a password
- **WHEN** an administrator calls `SendPasswordEmail` for a user who has a password
- **THEN** the response is `200` with `kind` `PASSWORD_EMAIL_KIND_RESET`, and the user receives the password-reset email

#### Scenario: A realm without passwords
- **WHEN** an administrator calls `SendPasswordEmail` in a realm that allows only `passkey`
- **THEN** the response is `200` with `kind` `PASSWORD_EMAIL_KIND_SETUP`, and the link asks for no password

#### Scenario: A realm that allows only providers
- **WHEN** an administrator calls `SendPasswordEmail` in a realm that allows only `federation`
- **THEN** the response is `409`, and no email is sent

#### Scenario: The rate limit
- **WHEN** an administrator calls `SendPasswordEmail` a fourth time for one user within 15 minutes
- **THEN** the response is `429`

#### Scenario: A sub-admin and a higher-ranked user
- **WHEN** a caller with `hearth.users.admin` sends a password email to a user who holds a higher admin role than the caller
- **THEN** the response is `403`, and no email is sent

### Requirement: The console sends the same password email
The console's "Send reset email" action on a user and its bulk "Send invite" action SHALL send the email that `SendPasswordEmail` sends for that user, with the same limits.

#### Scenario: Inviting a user who has no password
- **WHEN** an operator selects a user with no password and runs the bulk "Send invite" action
- **THEN** the user receives the `welcome` email with a set-password link

### Requirement: The welcome email and the set-password page
Hearth SHALL ship built-in HTML and text templates for the `welcome` email kind. A realm's stored `welcome` template SHALL accept the placeholders `{{user_email}}` and `{{set_password_url}}`. The reset page SHALL title a set-password link "Set your password", and a reset link "Reset your password".

#### Scenario: The page for a set-password link
- **WHEN** a user opens the link from a `welcome` email
- **THEN** the page says "Set your password", and the password the user submits becomes the user's password

### Requirement: Mailed links return to where the person came from
A magic link that is requested on the sign-in page SHALL lead, after it is redeemed, to the page that the sign-in began for. `POST /v1/{realm}/auth/magic-link` SHALL accept an optional `return_to` and refuse with `400` a value that is not an authorization URL of that realm. Hearth SHALL store the target with the link, SHALL NOT put it in the mailed URL, and SHALL check it again when the link is used. A target other than the authorization page SHALL lose its query.

#### Scenario: Back to the application
- **WHEN** a person comes from an application, asks for a link and opens it in another browser
- **THEN** the sign-in continues at the authorization request of the application

#### Scenario: A foreign address
- **WHEN** the API gets `return_to=https://evil.example/authorize?client_id=x`
- **THEN** the answer is `400` and no email is sent

#### Scenario: A page that can be prefilled
- **WHEN** a link is requested with the target `/ui/device?user_code=ABCD-EFGH`
- **THEN** the redeemed link leads to `/ui/device` without the code

### Requirement: A mailed link follows the realm's methods
A sign-in link that a person asked for SHALL be refused when the realm no longer allows `magic_link`, and a password link when it no longer allows `password`. A sign-in link that an administrator sent SHALL be refused when the realm allows `password` again, or neither `magic_link` nor `passkey`.

#### Scenario: A method is switched off
- **WHEN** a magic link was mailed and the realm then removes `magic_link`
- **THEN** the link opens no session

### Requirement: First sign-in by mail in a realm without passwords
In a realm that allows `magic_link` or `passkey` but not `password`, an accepted invitation that makes an account and the administrator's password email SHALL ask for no password. The mailed link SHALL be the proof of the address and SHALL sign the person in, after a second factor if one is due.

- Where the realm does not allow `magic_link`, a person without a passkey SHALL set one up before a session starts.
- A person who has a passkey SHALL prove it, if `mfa_methods` allows passkeys or the realm allows neither `password` nor `magic_link`.
- Where the realm does not allow `magic_link`, Hearth SHALL NOT send such a mail to a person who asks for it themselves.

#### Scenario: An invitation to a passkey realm
- **WHEN** a new person accepts an invitation in a realm that allows only `passkey`
- **THEN** the page asks for no password, and the next page sets up a passkey
- **AND** no session exists until the passkey is registered

#### Scenario: The code of an invitation on the registration page
- **WHEN** a new person enters the code of the invitation on the registration page of such a realm
- **THEN** the next page sets up a passkey, as after the link

#### Scenario: The administrator's mail
- **WHEN** an administrator sends the password email in a realm that allows only `passkey`
- **THEN** its link works once and opens the passkey set-up

### Requirement: A dead password link is refused before the form
When a person opens a used, replaced or expired link, the reset page SHALL answer `400` and SHALL show no password form. A form that is sent with such a link SHALL set no password.

#### Scenario: A used link
- **WHEN** a person opens a password link a second time
- **THEN** the page says that the link was used or has expired, and shows no form

### Requirement: Own mail templates are checked before the first mail
The server SHALL render each mail that can be replaced (`verification`, `setup`, `magic_link`, `password_reset`, `welcome`, `invitation`, `test`) with the files of `email.templates_dir` at the start, and SHALL NOT start when the directory does not exist, when a file has a syntax error or an unknown variable, or when only one of the `.html` and `.txt` files of a mail exists. `hearth config validate` SHALL make the same check. The error SHALL name the file and the reason.

#### Scenario: A template uses an unknown variable
- **WHEN** `verification.txt` uses `{{ verify_url }}`
- **THEN** `hearth config validate` fails and names `verification.txt` and `verify_url`

### Requirement: Mails and pages name the configured lifetime
The built-in mail with a password-reset link or a magic link, and the page after a reset request, SHALL name the lifetime that is configured for the realm.

#### Scenario: A realm shortens the reset link
- **WHEN** the lifetime of the reset link is 2 hours
- **THEN** the mail and the page say "2 hours"

