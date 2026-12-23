## ADDED Requirements

### Requirement: Dynamic registration follows RFC 7591 at both addresses
`POST /register` and `POST /realms/{name}/register` SHALL give the same answer to the same body. A body without `token_endpoint_auth_method` and without `jwks` SHALL register a `client_secret_basic` client and return its secret once. Metadata that Hearth does not know SHALL be ignored (RFC 7591 §2).

#### Scenario: A body with a name and a redirect URI
- **WHEN** a client registers at either address with only `client_name` and `redirect_uris`
- **THEN** the answer is `201` with `token_endpoint_auth_method: "client_secret_basic"` and a `client_secret`

#### Scenario: A public client
- **WHEN** a client registers with `token_endpoint_auth_method: "none"`
- **THEN** the answer has no `client_secret`

#### Scenario: Unknown metadata
- **WHEN** a body also carries `client_uri` or `contacts`
- **THEN** the registration succeeds

### Requirement: Dynamic registration refuses metadata it cannot honour
A registration that asks for a response type other than `code`, a grant type outside `grant_types_supported`, an empty `grant_types` or a member of the wrong JSON type SHALL be refused with `400 invalid_client_metadata`.

#### Scenario: The implicit grant
- **WHEN** a client registers with `grant_types: ["implicit"]` at either address
- **THEN** the answer is `400` with `error: "invalid_client_metadata"`

### Requirement: Machine grants need an administrator
Dynamic registration SHALL refuse the grant types `client_credentials`, `urn:ietf:params:oauth:grant-type:jwt-bearer` and `urn:ietf:params:oauth:grant-type:token-exchange` with `400 invalid_client_metadata`, in the `open` and the `authenticated` mode. An administrator registers such a client through the admin API, the console or `hearth.yaml`.

#### Scenario: A registration asks for client credentials
- **WHEN** a client registers with `grant_types: ["client_credentials"]`, with or without an initial access token
- **THEN** the answer is `400` with `error: "invalid_client_metadata"`

### Requirement: Registration refuses a setting that an administrator makes
Dynamic registration SHALL refuse a body with `require_pkce`, `trust_level`, `require_consent`, `access_token_authorization`, `declared_scopes`, `consent_spans_orgs`, `mfa_required` or `cors_origins` with `400 invalid_client_metadata`, so that no client believes that it made the setting.

#### Scenario: A client tries to switch PKCE off
- **WHEN** a client registers with `require_pkce: false`
- **THEN** the answer is `400` with `error: "invalid_client_metadata"`
