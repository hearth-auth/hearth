## ADDED Requirements

### Requirement: The sign-in page shows what the realm allows
The sign-in page of a realm SHALL offer exactly the methods in `allowed_auth_methods`; an absent list allows every method. The password form and "Forgot password?" SHALL appear only with `password`, the form that mails a sign-in link only with `magic_link`, the passkey button and every passkey request of the page's script only with `passkey`, and the provider buttons only with `federation`. This SHALL hold for every rendering of the page, error pages included. The sign-in page of the system realm SHALL always offer the password and the passkey, and SHALL NOT offer a mailed link.

#### Scenario: A realm of mailed links
- **WHEN** a realm allows only `magic_link` and a person opens its sign-in page
- **THEN** the page has a form for the email address that mails a sign-in link
- **AND** it has no password field, no "Forgot password?" and no passkey button

#### Scenario: An error page
- **WHEN** a realm allows only `passkey` and the sign-in page is rendered with an error
- **THEN** the page offers the passkey button and no other way to sign in

### Requirement: The forgot-password pages are closed in a realm without passwords
In a realm that does not allow `password`, the forgot-password page SHALL answer `403` and SHALL say that passwords are not used, and a request for a reset mail SHALL send none. The system realm SHALL keep its forgot-password page.

#### Scenario: The page is opened or its form is sent
- **WHEN** a realm does not allow `password` and a person opens its forgot-password page or sends its form
- **THEN** the answer is `403` with a page that says that passwords are not used
- **AND** no email is sent

### Requirement: The sign-in page accepts a login hint
The sign-in page SHALL fill its email field with the query parameter `login_hint` when the value has at most 254 bytes. It SHALL NOT look up the account.

#### Scenario: A hint
- **WHEN** a person opens the sign-in page with `login_hint=ana@example.com`
- **THEN** the email field holds that address

#### Scenario: A hint that is too long
- **WHEN** `login_hint` has 300 bytes
- **THEN** the email field is empty

### Requirement: A sign-in page asks for one passkey at a time
The script of the sign-in page SHALL end its waiting autofill request before the passkey button starts a request.

#### Scenario: The button after the page has loaded
- **WHEN** the autofill request waits and the person presses the passkey button
- **THEN** the browser runs the request of the button

### Requirement: A failed or expired sign-in returns to its realm
A second step or a set-up that has expired or ended SHALL lead back to the sign-in page of the realm in which it began.

#### Scenario: An expired second step
- **WHEN** a person of realm `acme` opens the code page after the pending sign-in has ended
- **THEN** they are sent to `/ui/realms/acme/login`

### Requirement: A full realm says so
When the quota `max_sessions` of the realm refuses a sign-in, Hearth SHALL say that the service has reached its limit of sessions, with status `429`, and only after the first factor was proved.

#### Scenario: The right password in a full realm
- **WHEN** a realm has reached `max_sessions` and a person enters the right password
- **THEN** the page names the limit of sessions

#### Scenario: A wrong password in a full realm
- **WHEN** the same realm gets a wrong password
- **THEN** the page is the one that every wrong password gets

### Requirement: `/ui` leads each person to their own start page
`/ui` SHALL show the console to an administrator of the system realm and SHALL redirect every other signed-in person to `/ui/account`. The account page SHALL link to the connected apps and to the linked accounts. `/ui/account/consents` SHALL redirect to `/ui/account/applications`.

#### Scenario: Person without administrator rights
- **WHEN** a user of a realm signs in without an application
- **THEN** the browser shows the account page

#### Scenario: The old address of the connected apps
- **WHEN** a signed-in user opens `/ui/account/consents`
- **THEN** the browser goes to `/ui/account/applications`

### Requirement: Signed-in pages show the realm of the session
A page of a signed-in person SHALL show the theme of the realm of that session. Text on a button in `web.primary_color` SHALL be dark or white, whichever has the higher contrast.

#### Scenario: Two realms with different colors
- **WHEN** a person of realm B opens the account page after somebody else opened a page of realm A
- **THEN** the page has the colors of realm B

#### Scenario: A dark button color
- **WHEN** a realm sets `web.primary_color: "#1e4d8c"`
- **THEN** the text on its buttons is white

## MODIFIED Requirements

### Requirement: Only operators see the console and server-wide data
An operator is an account of the system realm that holds `hearth.admin`. Every page SHALL show the console's menu to operators only. The dashboard SHALL show totals over all realms, configuration warnings and dropped realms to operators only.

#### Scenario: An administrator of an ordinary realm
- **WHEN** a user who holds `hearth.admin` in realm `acme` opens `/ui`
- **THEN** the browser goes to `/ui/account`
- **AND** that page shows no link into `/ui/admin`, no total, no configuration warning and no dropped realm

#### Scenario: An operator
- **WHEN** a system-realm user who holds `hearth.admin` opens the dashboard
- **THEN** the page shows the console's menu, the totals, the configuration warnings and the dropped realms
