# ui-routing Specification

## Purpose
Realm-name reservation and the admin-console route rules: how a realm is named in a URL, and which names a realm cannot take.
## Requirements
### Requirement: R-1 Realm-scoped admin URLs carry the realm in the path
Every realm-scoped admin URL MUST have the form `/ui/admin/realms/{realm_name}/{sub-resource}/...`, where `{realm_name}` is the realm's slug. The `TargetRealm` extractor SHALL recover the realm from this path segment and from no other source, except the system-realm sentinel (R-3). The realm-scoped surfaces are: users, groups, organizations, applications, sessions, audit, rbac, permission resolver, claims, realm-admin grants, and realm deletion. The first-run onboarding wizard under `/ui/admin/onboarding/...` is the one exception: its steps carry the realm being set up as a `realm` query parameter on `GET` steps and as a `realm` form field on `POST` steps.

#### Scenario: A realm-scoped page
- **WHEN** an admin requests `GET /ui/admin/realms/acme/users`
- **THEN** the page lists the users of realm `acme`

#### Scenario: A realm-scoped form
- **WHEN** an admin submits a form on a page under `/ui/admin/realms/acme/`
- **THEN** the form posts to a URL under `/ui/admin/realms/acme/`, and the change applies to realm `acme`

#### Scenario: Onboarding wizard step
- **WHEN** an operator continues from the realm step of the onboarding wizard with realm `acme`, which `hearth.yaml` declares
- **THEN** the next step is `/ui/admin/onboarding/app?realm=acme`

### Requirement: R-2 System-scoped admin URLs carry no realm
Admin pages that operate on system-wide state, or that span all realms, MUST live under `/ui/admin/...` with no realm in the path:

| URL | Purpose |
|---|---|
| `/ui/admin` | admin home; redirects (`307`) to `/ui/admin/realms` |
| `/ui/admin/realms` | list of all realms |
| `/ui/admin/admin-users` | system-realm operators (a system-realm view, see R-3) |
| `/ui/admin/admin-users/new` | create a system-realm operator |
| `/ui/admin/settings/...` | check, compare and download a copy of `hearth.yaml`; no route writes the file |
| `/ui/admin/api/config/reload` | config reload |
| `/ui/admin/api/nav/realms` | sidebar realm tree |
| `/ui/admin/test-email` | email transport test |
| `/ui/admin/api-tokens` | mint a short-lived system-realm API token; system-realm operators only, with a fresh password and second-factor step-up |

#### Scenario: The realm list
- **WHEN** an admin requests `GET /ui/admin/realms`
- **THEN** the page lists every realm, and its URL names no realm

#### Scenario: System-realm operators
- **WHEN** an admin requests `GET /ui/admin/admin-users`
- **THEN** the page lists the operators of the system realm

#### Scenario: Admin home
- **WHEN** an admin requests `GET /ui/admin`
- **THEN** the server answers `307` with `Location: /ui/admin/realms`

### Requirement: R-3 The system realm is addressed by a sentinel or the `system` slug
A system-realm view operates on the realm whose UUID is `RealmId::nil()`. The `TargetRealm` extractor SHALL resolve the explicit query sentinel `?admin_target=system` to the system realm. It SHALL also resolve the path slug `system` (`/ui/admin/realms/system/...`) to the system realm, even though the system realm has no name-index entry and is not listed among the realms. Links to a system-realm user carry both, for example `/ui/admin/realms/system/users/{id}?admin_target=system`. Apart from the onboarding wizard's `realm` parameter (R-1), `admin_target=system` SHALL be the only query-based realm signal. The `admin-users` admin pages SHALL reuse the generic user-management handlers for the system realm.

#### Scenario: A system-realm user page by sentinel
- **WHEN** an admin requests a user-management page with `?admin_target=system`
- **THEN** the page operates on the system realm

#### Scenario: A system-realm user page by slug
- **WHEN** an admin requests `GET /ui/admin/realms/system/users/{id}` for a system-realm operator
- **THEN** the page operates on the system realm

### Requirement: R-4 Realm names exclude admin route keywords
A realm name MUST NOT collide with any first-segment sub-resource keyword used under `/ui/admin/realms/{name}/...`. Realm-name validation SHALL reject these names when `hearth.yaml` is checked:

`abuse`, `admins`, `agents`, `api`, `applications`, `approvals`, `audit`, `claims`, `config`, `delete`, `groups`, `identity-providers`, `new`, `organizations`, `permissions`, `rbac`, `sessions`, `settings`, `status`, `test-email`, `users`, `webhooks`

The set SHALL be closed. Adding a new sub-resource keyword to the route map MUST also add it to this set.

#### Scenario: A reserved name
- **WHEN** `hearth.yaml` declares a realm named `users` or `agents`
- **THEN** `hearth config validate` and the start refuse the file because the name is reserved

#### Scenario: Every route keyword is reserved
- **WHEN** a route exists whose first segment under `/ui/admin/realms/{name}/` is a literal keyword
- **THEN** that keyword is in the reserved set

#### Scenario: Regression — route keywords missing from the reserved set
- **WHEN** `hearth.yaml` declares a realm named `webhooks`, `config`, `identity-providers`, `abuse` or `approvals`
- **THEN** `hearth config validate` and the start refuse the file because the name is reserved

### Requirement: R-5, R-9 The target realm resolves from the sentinel or the path only
The `TargetRealm` extractor MUST resolve in exactly this order:

1. The query `?admin_target=system` resolves to the system realm (R-3).
2. The path segment of `/ui/admin/realms/{name}/...` resolves to that realm (R-1).
3. There is no further fallback. If neither matched, the extractor SHALL answer `404 Not Found` to a `GET`, and `400 Bad Request` to any other method.

No realm-less admin route is registered for a realm-scoped surface, so a request to a URL such as `/ui/admin/users` SHALL get the branded `404` page, whatever its method. The extractor SHALL NOT read a `?realm=<name>` query parameter, SHALL NOT read a `hearth_ui_admin_target` cookie, and SHALL NOT default to the first non-system realm. An old realm-less URL SHALL NOT redirect to a realm-qualified one; it no longer exists.

#### Scenario: Realm-less GET
- **WHEN** an admin requests `GET /ui/admin/users`, with no realm in the path
- **THEN** the server answers `404`

#### Scenario: Realm-less mutation
- **WHEN** an admin sends `POST /ui/admin/users/{id}/delete`, with no realm in the path
- **THEN** the server answers `404`, and no user is deleted

#### Scenario: A `?realm=` query is ignored
- **WHEN** an admin requests `GET /ui/admin/users?realm=acme`
- **THEN** no realm is resolved from the query, and the server answers `404`

#### Scenario: A stale realm cookie is ignored
- **WHEN** a request without realm context carries a `hearth_ui_admin_target` cookie naming a realm
- **THEN** the extractor does not resolve that realm

### Requirement: R-6 Switching realms is a navigation
Switching realms SHALL be a navigation, not a state change. Realm navigation SHALL use plain `<a>` links. The realm list links each realm to its workspace, `/ui/admin/realms/{name}`. The sidebar realm tree links each realm to its section pages, `/ui/admin/realms/{name}/{section}`. A switch does not keep the current sub-path. There SHALL be no `POST /admin/switch-realm` handler and no `hearth_ui_admin_target` cookie. An admin who wants to work in realm B navigates to a URL that names realm B. The system-realm switch, the "Admin users" tab in the sidebar, SHALL be a hard-coded link to `/ui/admin/admin-users`.

#### Scenario: Switching realm from the sidebar
- **WHEN** an admin on `/ui/admin/realms/acme/users/{id}` picks the Groups entry of realm `beta` in the sidebar realm tree
- **THEN** the browser navigates to `/ui/admin/realms/beta/groups`

#### Scenario: Opening a workspace from the realm list
- **WHEN** an admin picks realm `beta` on `/ui/admin/realms`
- **THEN** the browser navigates to `/ui/admin/realms/beta`

#### Scenario: No switch endpoint
- **WHEN** a client sends `POST /admin/switch-realm`
- **THEN** no handler exists for it, and no cookie is set

### Requirement: R-7 Realm meta-management lives under the realm path
Operations that act on a realm itself MUST live under `/ui/admin/realms/{name}/...`, keyed by the realm name and not by its UUID:

| URL | Purpose |
|---|---|
| `/ui/admin/realms/{name}` | workspace landing |
| `/ui/admin/realms/{name}/admins/picker` | HTMX picker |
| `/ui/admin/realms/{name}/admins/grant` | grant realm admin |
| `/ui/admin/realms/{name}/admins/{uid}/revoke` | revoke realm admin |
| `/ui/admin/realms/{name}/claims` | claims config view |
| `/ui/admin/realms/{name}/delete` | delete the realm |

The realm-admin grants list is a section of the workspace landing page `/ui/admin/realms/{name}`. There is no separate `/ui/admin/realms/{name}/admins` page.

#### Scenario: Delete a realm by name
- **WHEN** an admin sends `POST /ui/admin/realms/doomed/delete`
- **THEN** realm `doomed` is deleted

#### Scenario: A UUID in place of the name
- **WHEN** an admin requests `GET /ui/admin/realms/{realm-uuid}`, with the realm's UUID in the name position
- **THEN** no realm by that name exists, and the server answers `404`

### Requirement: R-8 Admin pages emit only realm-qualified links
No admin template MAY emit a URL that matches the regex `/ui/admin/(users|groups|organizations|applications|sessions|audit|rbac|permissions)(\/|$)`; such a URL lacks realm context and SHALL NOT appear. Every realm-scoped link MUST have the form `/ui/admin/realms/{{ realm_name }}/...`.

#### Scenario: Crawl of the admin console
- **WHEN** a crawler follows every link and form action on the admin pages
- **THEN** no URL matches `/ui/admin/(users|groups|organizations|applications|sessions|audit|rbac|permissions)(\/|$)`

#### Scenario: Regression — realm-less sessions filter links
- **WHEN** the admin template source is scanned for URLs, including branches that do not render today, such as the `is_global` branch of the sessions list
- **THEN** no URL names `/ui/admin/sessions` or another realm-scoped keyword without a realm, whether `/`, `?` or the end of the URL follows the keyword

### Requirement: A hosted form can be sent again after an error
A hosted sign-in, second-factor, set-up or registration page that shows its form again after an error SHALL carry a valid form token, so that the next correct input is accepted.

#### Scenario: Right password after a wrong one
- **WHEN** a user enters a wrong password, and then the right one on the page that follows
- **THEN** the user is signed in

#### Scenario: Right code after a wrong one
- **WHEN** a user enters a wrong e-mail code or a wrong first TOTP code, and then the right one on the page that follows
- **THEN** the code is accepted

#### Scenario: Corrected registration
- **WHEN** the two passwords of a registration differ, and the user corrects them on the page that follows
- **THEN** the registration goes through

### Requirement: The overload page leads back
When Hearth refuses a password or recovery code because it is too busy, it SHALL answer `503` with `Retry-After` and a link to the page the user came from, with the same realm and `return_to`. The pages that change the address, unlink a provider or link one while signed in, and the page for a new admin token, SHALL show their form again, with `Retry-After`, instead. The refusal SHALL NOT use up a single-use ticket.

#### Scenario: Overload at a realm's sign-in page
- **WHEN** the server refuses a sign-in at `/ui/realms/acme/login` because it is too busy
- **THEN** the page links to `/ui/realms/acme/login` with the same `return_to`

#### Scenario: Overload while linking an outside sign-in
- **WHEN** the server is too busy to check the password that links an outside sign-in
- **THEN** the same confirmation page opens again and accepts the password

### Requirement: Only operators see the console and server-wide data
An operator is an account of the system realm that holds `hearth.admin`. Every page SHALL show the console's menu to operators only. The dashboard SHALL show totals over all realms, configuration warnings and dropped realms to operators only.

#### Scenario: An administrator of an ordinary realm
- **WHEN** a user who holds `hearth.admin` in realm `acme` opens `/ui`
- **THEN** the browser goes to `/ui/account`
- **AND** that page shows no link into `/ui/admin`, no total, no configuration warning and no dropped realm

#### Scenario: An operator
- **WHEN** a system-realm user who holds `hearth.admin` opens the dashboard
- **THEN** the page shows the console's menu, the totals, the configuration warnings and the dropped realms

### Requirement: The config editor does not write the file
The console's config editor SHALL offer to edit, check, compare and download a copy of `hearth.yaml`, and SHALL have no route that writes the file on the server. The page, the comparison and the download SHALL show a literal secret, every header value of `observability.otlp.headers` and the user part of every URL as `<hidden-secret>` and a `${VAR}` reference as it is written. Hearth SHALL refuse to load a file in which a value holds `<hidden-secret>`. The answer to a check SHALL NOT hold the value of an environment variable or of a hidden secret.

#### Scenario: An operator downloads the file
- **WHEN** `hearth.yaml` holds a literal `client_secret` and an operator downloads it from the console
- **THEN** the download holds `<hidden-secret>` in its place, and the file on the server is unchanged

#### Scenario: A checked document refers to a server secret
- **WHEN** a document that puts `${HEARTH_KEK}` in a field that echoes its value is checked
- **THEN** the answer names the field and says that the value is not valid, without the value

### Requirement: The check names the realms that the file would archive
The answer to a check and the comparison SHALL name each active or suspended realm that the edited file does not declare, when the file has a `realms` block, and SHALL say that Hearth archives such a realm.

#### Scenario: A realm is missing from the edited file
- **WHEN** realms `alpha` and `bravo` exist and an operator checks a file that declares only `alpha`
- **THEN** the answer names `bravo`

### Requirement: The setup wizard creates no realm
The first step of the setup wizard SHALL show how to declare a realm in `hearth.yaml` and SHALL create no realm. The application step SHALL answer `404` for a realm that does not exist.

#### Scenario: The realm is not loaded yet
- **WHEN** an operator continues with realm `acme` before Hearth has loaded a file that declares it
- **THEN** the answer is `404`, says to declare the realm in `hearth.yaml`, and no realm exists

### Requirement: Pages of a switched-off agent capability do not exist
When `agent_auth.capabilities.identity` is off, every page under `/ui/admin/realms/{realm_name}/agents` MUST answer `404`. When `agent_auth.capabilities.approval` is off, every page under `/ui/account/approvals` and `/ui/admin/realms/{realm_name}/approvals` MUST answer `404`. No page and no realm navigation SHALL link to a page that is switched off. `/ui/consent/delegations` SHALL be served in every configuration, because ordinary applications can exchange tokens too. While `identity` is off, the account page SHALL link to it only for a user who has an active delegation.

#### Scenario: Approvals are switched off
- **WHEN** `approval` is off and a user opens `/ui/account`, or an operator opens the realm navigation
- **THEN** neither links to approvals
- **AND** `/ui/account/approvals` and `/ui/admin/realms/acme/approvals` answer `404`

#### Scenario: Agents are switched off and an application acts for the user
- **WHEN** `identity` is off and an application holds a delegation of the user
- **THEN** the account page links to `/ui/consent/delegations`, and the user can revoke it there

### Requirement: Operators manage agents in the console
The console SHALL list the agents of a realm at `/ui/admin/realms/{realm_name}/agents`, in pages and with a filter by status. Each row SHALL show the name, the owner by name, the status, the creation time and, for an agent that is not served, the reason. An operator SHALL be able to create an agent there, with an owner given by e-mail address or organization slug, and to suspend, reactivate, revoke and delete it and to issue a new client secret. A client secret MUST be shown once, to the session that made it. Each change MUST be recorded in the audit log with the operator as the actor. The pages of the application that is an agent's login SHALL link to the agent. The approval pages of the console SHALL show the name of the agent and the e-mail address of the user, and link to the agent.

#### Scenario: An agent is created in the console
- **WHEN** an operator submits the form for a new agent
- **THEN** the page of the agent shows its client ID and its secret
- **AND** the same page opened again does not show the secret
- **AND** an `AgentCreated` event names the operator

#### Scenario: The owner is unknown
- **WHEN** no user of the realm has the e-mail address, and no organization has the slug
- **THEN** no agent is created, and the form is shown again with the reason and the typed values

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

