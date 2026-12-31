## ADDED Requirements

### Requirement: Admin path values stay in their path segment
An `AdminClient` method that puts an id or a role name in the URL path SHALL keep it inside its own path segment. It SHALL percent-encode the value, and SHALL refuse an empty value, `.` and `..` before it sends a request: TypeScript throws and Go returns `ConfigurationError`, Python raises `ValueError`. This covers the TypeScript, Python and Go SDKs.

#### Scenario: Dot segments
- **WHEN** an application calls `removeMemberRole("..", "..", roleId)`
- **THEN** the call fails, no request is sent, and the role still exists

#### Scenario: Slash in an id
- **WHEN** an application calls `deleteUser("../roles/r")`
- **THEN** the request path is `/admin/users/..%2Froles%2Fr`

### Requirement: Client updates use the words of the update route
Where an SDK's `updateClient` takes `trust_level` and `access_token_authorization` (TypeScript and Python), it SHALL send `trust_level` and `access_token_authorization` as the snake_case words that `PATCH /admin/applications/{id}` reads. Where it also accepts the proto enum names, it SHALL translate them. It SHALL refuse a value it does not know before it sends a request.

#### Scenario: Proto name in an update
- **WHEN** an application calls the TypeScript `updateClient` with `access_token_authorization: "INTROSPECTION"`
- **THEN** the SDK sends `introspection`, and the client is stored in introspection mode
