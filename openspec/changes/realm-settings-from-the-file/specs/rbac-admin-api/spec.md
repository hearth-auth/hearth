## ADDED Requirements

### Requirement: Realm settings are written in hearth.yaml only
Hearth SHALL refuse `PATCH /admin/realms/{id}/config`, `PATCH /admin/realms/{id}/branding`, `PUT /admin/realms/{id}/email-templates/{kind}` and `DELETE /admin/realms/{id}/email-templates/{kind}` with `405` and `{"error": "method_not_allowed"}`, whose `message` SHALL name `hearth.yaml`. The console SHALL refuse its realm settings write in the same way. A refused write SHALL change nothing. The authentication, permission and realm checks SHALL run before the refusal. The reads of branding and email templates SHALL stay available.

#### Scenario: An admin writes a realm setting through the API
- **WHEN** a caller with `hearth.realm.admin` sends `PATCH /admin/realms/{id}/config` for its own realm
- **THEN** the answer is `405`, its message names `hearth.yaml`, and the stored realm is unchanged

#### Scenario: An admin aims the write at another realm
- **WHEN** a realm-scoped admin sends the same request for a realm that is not its own
- **THEN** the answer is `403`

### Requirement: Organizations are not in hearth.yaml
Hearth SHALL refuse a `hearth.yaml` that holds `realms.<name>.organizations`, and the error SHALL name the key and `/admin/organizations`. An upgrade SHALL NOT archive or change an organization that an earlier version created from the file.

#### Scenario: A file from an earlier version
- **WHEN** Hearth starts with a file that holds `realms.acme.organizations`
- **THEN** it does not start, and the error says that organizations are managed through the console and `/admin/organizations`

### Requirement: A declared application changes in hearth.yaml only
Hearth SHALL refuse a change or a deletion of an application that `hearth.yaml` declares, through the admin API and the console, with `409`, and SHALL change nothing. A request that names only values which the application already has SHALL NOT be refused. Every reconcile SHALL apply each declared field, and SHALL apply the default of a field that the file no longer holds. `client_secret`, `confidential` and a removed `trust_level` are not covered by this requirement.

#### Scenario: An admin changes a declared application
- **WHEN** an admin sends `PATCH /admin/applications/{id}` for a declared application
- **THEN** the answer is `409` and the application is unchanged

#### Scenario: The operator removes a key
- **WHEN** the operator removes `cors_origins` from a declared application and Hearth reconciles again
- **THEN** the application has no allowed origins
