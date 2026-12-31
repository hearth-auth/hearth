## ADDED Requirements

### Requirement: Dynamic registration keeps the logout addresses
Dynamic registration SHALL accept `post_logout_redirect_uris`, `backchannel_logout_uri` and `frontchannel_logout_uri`, store them, and return them in the answer. An address that the admin API would refuse SHALL be `400 invalid_client_metadata`. A front-channel or back-channel logout address SHALL name a host and SHALL NOT contain a user name or a backslash.

#### Scenario: A client registers its logout addresses
- **WHEN** a client registers with the three fields
- **THEN** the answer repeats them
- **AND** a sign-out may return to one of the `post_logout_redirect_uris`

### Requirement: A third-party application always asks for consent
A third-party application SHALL ask the user for consent, wherever it came from: `hearth.yaml`, the admin API, the console, dynamic registration, an import or a backup. Hearth SHALL refuse a change that sets `require_consent: false` on an application that is third party after the change. The Keycloak import SHALL take no notice of `consentRequired: false`, and its report SHALL name the applications that say so.

#### Scenario: An operator turns the consent off
- **WHEN** an operator updates a third-party application with `require_consent: false`
- **THEN** the change is refused with `400`, and the application still asks

#### Scenario: An application that had no consent page in Keycloak
- **WHEN** an application with `consentRequired: false` is imported from Keycloak, and a user signs in to it for the first time
- **THEN** the user sees the consent page
- **AND** the application can use no tool in the user's name before the user agrees

## MODIFIED Requirements

### Requirement: A presented assertion is always a private_key_jwt attempt
On every surface that reads `client_assertion` or `client_assertion_type` (every `/token` grant, `/as/par`, `/introspect`, `/revoke`, `/device_authorization` and their realm twins), a request that carries either field MUST have `client_assertion_type` equal to `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and a non-empty `client_assertion`, and that assertion MUST verify for the named client, else the response SHALL be `401 invalid_client`. Such a request SHALL never fall through to the secret check, to `none`, or to "no client authentication". An assertion beside a secret (Basic or body) SHALL be refused with `400 invalid_request` (RFC 6749 §2.3). A blank field counts as absent. A grant that does not otherwise authenticate the client (`jwt-bearer`) SHALL still verify a presented assertion.

#### Scenario: A wrong assertion type
- **WHEN** a request carries a `client_assertion` with `client_assertion_type` other than the jwt-bearer URN
- **THEN** the response is `401 invalid_client`

#### Scenario: An assertion type without an assertion
- **WHEN** a public client sends `client_assertion_type` with no `client_assertion`
- **THEN** the response is `401 invalid_client`, not a public-client success

#### Scenario: An assertion and a secret together
- **WHEN** a request carries both a `client_assertion` and a `client_secret`
- **THEN** the response is `400 invalid_request`

#### Scenario: Blank fields
- **WHEN** a public client sends empty `client_assertion` and `client_assertion_type` fields
- **THEN** the fields are treated as absent
