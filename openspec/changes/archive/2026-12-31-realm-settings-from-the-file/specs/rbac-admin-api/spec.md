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
Hearth SHALL refuse a change or a deletion of an application that `hearth.yaml` declares, and SHALL change nothing: the admin API with `409`, the console with a message that names `hearth.yaml`. An admin API request that names only values which the application already has SHALL NOT be refused. Every reconcile SHALL apply each declared field, and SHALL apply the default of a field that the file no longer holds. This includes `client_secret` and `confidential`: Hearth SHALL refuse to generate a secret for a declared application. When the file leaves a confidential application without a secret and without `jwks`, and does not say `confidential: false`, Hearth SHALL change nothing of that application, its old secret included, and the file SHALL NOT count as applied until it names a secret, `jwks` or `confidential: false`. An application is declared when the reconcile stored it as declared, not because of the form of its identifier.

#### Scenario: An admin changes a declared application
- **WHEN** an admin sends `PATCH /admin/applications/{id}` for a declared application
- **THEN** the answer is `409` and the application is unchanged

#### Scenario: The operator removes a key
- **WHEN** the operator removes `cors_origins` from a declared application and Hearth reconciles again
- **THEN** the application has no allowed origins

#### Scenario: The operator changes the secret
- **WHEN** the operator changes `client_secret` of a declared application and Hearth reconciles again
- **THEN** the new secret authenticates the application and the old secret does not

#### Scenario: The operator removes an application or the whole block
- **WHEN** `hearth.yaml` no longer names an application that it declared
- **THEN** the application is archived, and an authorization code issued before is refused, also after the application returns to the file

#### Scenario: A suspended realm
- **WHEN** a realm that declares applications is suspended and Hearth reconciles
- **THEN** the settings of the file are stored and the reconcile continues with the other realms

#### Scenario: A declared application whose change is refused
- **WHEN** Hearth refuses a change because it would remove the last credential of a declared application
- **THEN** the application still counts as declared, and a change or deletion through the admin API answers `409`

### Requirement: Consent of a declared application
An application without `trust_level` SHALL be third party, unless it says `require_consent: false`, which makes it first party. Hearth SHALL refuse a file in which `trust_level` and `require_consent` contradict each other.

#### Scenario: No trust level
- **WHEN** `hearth.yaml` declares an application without `trust_level` and without `require_consent`
- **THEN** the user approves the application on the consent screen

### Requirement: The state of one realm does not stop the server
Hearth SHALL refuse everything that the file alone shows to be wrong before the first write. It SHALL then apply the file to every realm, also after one realm failed, and SHALL report every realm and part that failed in one message. A suspended realm SHALL take the whole file and stay suspended. A realm whose deletion did not finish, and a declared realm whose name is in the cooldown after its deletion, SHALL be skipped with a log entry and SHALL NOT stop the start.

#### Scenario: A suspended realm
- **WHEN** a realm is suspended and the file changes its applications, providers and protected resources
- **THEN** the server starts, the realm has the new settings, and it is still suspended

#### Scenario: A deleted realm that the file still declares
- **WHEN** an admin deletes a realm that `hearth.yaml` declares, and the server starts within the cooldown
- **THEN** the server starts, the realm does not exist, and the other realms have the settings of the file

#### Scenario: Two realms fail
- **WHEN** the file cannot be applied to two realms because of damaged records
- **THEN** the server starts, one log message names both realms and the parts that failed, `/readyz` answers `200` with `"config": "not_applied"`, and the other realms have the settings of the file
