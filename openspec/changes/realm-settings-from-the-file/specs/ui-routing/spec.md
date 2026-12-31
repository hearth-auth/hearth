## ADDED Requirements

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

## MODIFIED Requirements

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
