## ADDED Requirements

### Requirement: An agent is served only while its owner is active
Hearth SHALL refuse to create an agent for a disabled user or a suspended organization, and to issue a client secret for an agent of such an owner. While the owner of an agent is disabled, suspended or deleted, Hearth SHALL refuse the agent on every path that serves it: sign-in, token exchange, tool calls, approvals, AATs and transaction tokens. A token that names the agent as subject or as an actor SHALL be refused at userinfo and `/v1/me/permissions` and introspect `active: false`, whoever its subject is. The check SHALL read the owner at each use and SHALL NOT change the agent, so the agent is served again when its owner is active again. An owner that still waits for the verification of its email address counts as active here. When its owner is disabled or suspended, every token that the agent got up to 60 seconds after that moment SHALL be refused, and SHALL stay refused when the owner is active again; until then the agent gets `503 temporarily_unavailable` with `Retry-After`. These are the 60 seconds of clock tolerance that every cut-off of an agent uses, the same as after a reactivation, because the clocks of two nodes can differ. The agent answers SHALL carry `not_served_reason` with `owner_disabled` or `owner_deleted` while it applies.

#### Scenario: The owner is disabled
- **WHEN** the owner of an active agent is disabled
- **THEN** the agent's next sign-in is refused with `invalid_client`
- **AND** a delegated token that names the agent as actor introspects `active: false`
- **AND** `GET /v1/agents/{id}` answers with `not_served_reason: owner_disabled`

#### Scenario: The owner is enabled again
- **WHEN** the owner is enabled again, at least 60 seconds after it was disabled
- **THEN** the agent's next sign-in succeeds
- **AND** the tokens from before the disabling stay refused

#### Scenario: The owner is enabled again at once
- **WHEN** the owner is enabled again less than 60 seconds after it was disabled, and the agent signs in
- **THEN** the agent gets `503 temporarily_unavailable` with a `Retry-After` header, and signs in after that many seconds

#### Scenario: The owner waits for verification
- **WHEN** an administrator creates an agent for a user who has not verified their email address yet
- **THEN** the agent is created, and its sign-in succeeds

### Requirement: An agent can get a new owner
`PATCH /v1/agents/{id}` SHALL accept `owner_type` and `owner_id` together, for a caller with `hearth.agents.admin`. The new owner MUST be active and in the same realm. A revoked agent keeps its owner. The change SHALL record an audit event that names the old and the new owner. A delegation and a waiting approval request stay bound to the user they name; neither SHALL move to the new owner. When the new owner is disabled at the same moment, the agent's tokens SHALL be cut off as if it had belonged to that owner before.

#### Scenario: A person leaves
- **WHEN** an administrator gives the agent of a disabled user to an active user
- **THEN** the agent is served again
- **AND** an audit event names the old and the new owner

#### Scenario: The old owner is deleted at the same moment
- **WHEN** an administrator gives an agent to a new owner while the old owner is being deleted, and the change is accepted
- **THEN** the agent and its login stay

#### Scenario: A disabled user as new owner
- **WHEN** the new owner is disabled
- **THEN** the change is refused with `403`, and the agent keeps its owner

### Requirement: Development mode keeps an explicit capability setting
`hearth serve --dev` SHALL turn on every agent capability that the configuration does not name. It SHALL keep an explicit `false`. When `identity` is `false`, `approval` and `advanced` are off too unless the configuration names them.

#### Scenario: An explicit false
- **WHEN** `hearth serve --dev` starts with `capabilities.advanced: false`
- **THEN** `/v1/aats` answers `404`, and `/v1/agents` is served
