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
