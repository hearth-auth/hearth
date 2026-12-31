# agent-identity Specification

## Purpose
The agent entity: registration, credentials, lifecycle, the agent card, and agent audit events.
## Requirements
### Requirement: An agent is its own entity type
Hearth SHALL model an agent as an entity type separate from users. An agent SHALL have its own identity lifecycle, capability declarations and audit trail, and a login of its own (see "An agent signs in like an app"). Every agent MUST belong to exactly one realm.

#### Scenario: An agent is created
- **WHEN** an operator creates an agent in a realm
- **THEN** the agent has its own identifier, a UUID, which the agent API returns bare
- **AND** it is not listed as a user

### Requirement: The agent record
An agent record MUST contain the fields below, with these limits.

| Field | Type | Rule |
|---|---|---|
| `agent_id` | `AgentId` (UUID) | Unique identifier. The API returns it as a bare UUID, and accepts the `agt_` prefixed form too. As a token `sub` it is `agt_<uuid>`. |
| `realm_id` | `RealmId` | Owning realm. |
| `owner_id` | `UserId` or `OrganizationId` | The human or organization that registered the agent. |
| `display_name` | String | 1–256 characters. |
| `description` | String, optional | At most 2048 characters. |
| `capabilities` | List of capability strings | Declared capabilities. |
| `status` | `Active`, `Suspended` or `Revoked` | Lifecycle state. |
| `max_delegation_depth` | Integer | From `1` to the act-chain ceiling (`security.max_act_chain_depth`, default `3`). Default `1`. The maximum number of hops this agent may delegate further. If the ceiling is later lowered below a stored value, the lower of the two applies. |
| `created_at` | Timestamp (UTC microseconds) | Creation time. |
| `updated_at` | Timestamp (UTC microseconds) | Last modification. |

A create or update that breaks a limit SHALL be refused.

#### Scenario: An empty display name
- **WHEN** an agent is created with an empty `display_name`
- **THEN** the request is refused

#### Scenario: A display name of 257 characters
- **WHEN** an agent is created or updated with a `display_name` longer than 256 characters
- **THEN** the request is refused

#### Scenario: A delegation depth out of range
- **WHEN** the act-chain ceiling is the default `3` and an agent is created with `max_delegation_depth` of `0` or `4`
- **THEN** the request is refused

#### Scenario: The delegation depth is omitted
- **WHEN** an agent is created without `max_delegation_depth`
- **THEN** the agent's `max_delegation_depth` is `1`

#### Scenario: A lowered ceiling caps a stored depth
- **WHEN** an agent has `max_delegation_depth` `5` and the operator lowers `security.max_act_chain_depth` to `3`
- **THEN** a token exchange by that agent is limited to a chain of depth `3`

### Requirement: An agent's owner exists in the same realm
An agent's `owner_id` MUST reference an existing user or organization in the same realm. Deleting the owning user or organization SHALL delete the agents it owns, so no agent is left without an owner.

#### Scenario: The owner does not exist
- **WHEN** an agent is created with an `owner_id` that names no user in the realm
- **THEN** the request is refused

#### Scenario: The owning user is deleted
- **WHEN** a user who owns agents is deleted
- **THEN** the agents that user owns are deleted too

### Requirement: A non-active agent takes no part in issuing tokens
Any agent status other than `Active` MUST block the agent from every token-issuing path. The paths are: AAT issuance, derivation and validation; approval-request creation and approval; transaction tokens; and capability-token validation. `Suspended` MUST block exactly as `Revoked` does, because the abuse monitor applies `Suspended` automatically.

#### Scenario: A suspended agent's AAT
- **WHEN** an AAT is presented for an agent that has been suspended since the AAT was issued
- **THEN** validation fails

#### Scenario: A revoked agent asks for a transaction token
- **WHEN** a revoked agent is the requesting or the target agent of a transaction token
- **THEN** no token is issued

#### Scenario: A suspended agent asks for approval
- **WHEN** an approval request is created for a suspended agent
- **THEN** the request is refused

### Requirement: Deleting an agent cascades
Agent deletion MUST revoke all active tokens of the agent, remove every RBAC role assignment whose subject is the agent, remove the agent from every group, delete the login of the agent, and emit an audit event. The cascade MUST remove the primary agent record last. The cascade MUST propagate the failure of every step. A partial delete SHALL therefore leave the agent resolvable and the delete retryable.

Token revocation is satisfied by subject resolution, not by enumeration. AAT validation, approval-request approval, transaction-token issuance and capability-token validation SHALL each resolve the agent and refuse a subject that is not an `Active` agent of the realm. A deleted agent's outstanding tokens therefore stop being honoured at their next use. An access token that the agent got with its own login stops being accepted when its login is deleted. Capability-token validation SHALL resolve the agent before it burns the single-use `jti`, so a token refused this way does not spend its one-shot slot.

#### Scenario: Credentials and grants go with the agent
- **WHEN** an agent with a login and role assignments is deleted
- **THEN** its login is refused at the token endpoint, and it has no role assignments or group memberships

#### Scenario: A capability token outlives its agent
- **WHEN** an unspent capability token is presented after its agent is deleted, suspended or revoked
- **THEN** it is refused
- **AND** its `jti` is not recorded as spent

#### Scenario: A step of the cascade fails
- **WHEN** the RBAC purge fails during an agent delete
- **THEN** the delete reports failure
- **AND** the agent record still resolves, and a second delete can complete the cascade

### Requirement: The agent management API
The protocol layer MUST expose these endpoints for agents.

| Operation | Method | Path |
|---|---|---|
| Create | POST | `/v1/agents` |
| Get | GET | `/v1/agents/{agent_id}` |
| List | GET | `/v1/agents` |
| Update | PATCH | `/v1/agents/{agent_id}` |
| Delete | DELETE | `/v1/agents/{agent_id}` |
| Suspend | POST | `/v1/agents/{agent_id}/suspend` |
| Reactivate | POST | `/v1/agents/{agent_id}/reactivate` |
| Revoke | POST | `/v1/agents/{agent_id}/revoke` |
| Get the login | GET | `/v1/agents/{agent_id}/login` |
| Update the login | PATCH | `/v1/agents/{agent_id}/login` |
| Issue a client secret | POST | `/v1/agents/{agent_id}/login/secret` |

Every endpoint in the table MUST require the `hearth.agents.admin` permission. The create body SHALL name the owner with `owner_type` (`user` or `organization`) and `owner_id` (a UUID); both are required, and the owner is never taken from the caller. An unknown `owner_type` or a malformed `owner_id` SHALL be refused with `400`. The list endpoint MUST support filtering by `owner_id`, `status` and capability. List pagination MUST follow the cursor pattern of the other list endpoints. Creation SHALL be refused once the realm's `max_agents` or `max_clients` quota is reached.

#### Scenario: Create an agent
- **WHEN** a caller with `hearth.agents.admin` posts a valid body with `owner_type` and `owner_id` to `/v1/agents`
- **THEN** the response is `201` with the agent record

#### Scenario: The owner is missing
- **WHEN** a create body leaves out `owner_type` or `owner_id`
- **THEN** the request is refused, and no agent is created

#### Scenario: A caller without the permission
- **WHEN** a caller whose token lacks `hearth.agents.admin` calls any agent endpoint
- **THEN** the request is refused

#### Scenario: List by status
- **WHEN** a caller lists `/v1/agents?status=suspended`
- **THEN** only suspended agents are returned, with a `next_cursor` when more remain

#### Scenario: The realm quota is reached
- **WHEN** an agent is created in a realm that already holds `max_agents` agents
- **THEN** the request is refused

### Requirement: The status-transition endpoints
The suspend, reactivate and revoke endpoints MUST expose the status transitions to operators. They take no request body. Each MUST return the updated agent record. Reactivating a revoked agent MUST be refused with `403`. Revoking an already-revoked agent MUST be idempotent and answer `200`. Each transition MUST emit its audit event: `agent_suspended`, `agent_reactivated` or `agent_revoked`. `agent_revoked` carries the `FailOperation` failure policy: a revocation that cannot be recorded MUST fail the request rather than succeed silently.

#### Scenario: Revoke twice
- **WHEN** an operator revokes an agent that is already revoked
- **THEN** the response is `200` with the agent record

#### Scenario: Reactivate a revoked agent
- **WHEN** an operator posts to `/v1/agents/{agent_id}/reactivate` for a revoked agent
- **THEN** the response is `403`

#### Scenario: The revocation cannot be audited
- **WHEN** the `agent_revoked` audit event cannot be written
- **THEN** the revoke request fails

### Requirement: Capabilities are informational
Agent capabilities SHALL be informational metadata. They SHALL NOT grant anything; RBAC permission grants do the enforcing. Capability strings SHOULD align with the tool names registered in the realm's tool registry. An agent MAY declare zero capabilities; such an agent is governed entirely by its RBAC grants.

#### Scenario: No capabilities
- **WHEN** an agent is created with an empty capability list
- **THEN** the agent is created

#### Scenario: A capability grants nothing
- **WHEN** an agent declares `urn:hearth:capability:email:send` but holds no `tool.send_email.*` permission
- **THEN** the declaration gives it no right to invoke `send_email`

### Requirement: Agent Cards
An Agent Card MUST be served at `/.well-known/agent.json?agent_id={agent_id}`. A request without `agent_id` SHALL be refused with `400`, and an `agent_id` that names no agent of the caller's realm SHALL answer `404`. The endpoint SHALL require a bearer token with the `hearth.agents.admin` permission. Hearth SHOULD serve an Agent Card for each registered agent, so other agents can discover it per the A2A protocol. The card MUST include `name`, `description`, `authentication` (`oauth2`) and `capabilities` (the skill list). The card MUST include `url`, the agent endpoint, when the agent has one: the agent's optional `endpoint_url`, an absolute `https` URL set at agent create or update. The card SHALL leave `url` out for an agent that has no endpoint, and SHALL NOT serve an empty `url`. The card MUST NOT expose internal implementation details, credential material, or the agent's full permission set. The card SHOULD include a `version` field for cache busting.

#### Scenario: Fetch a card
- **WHEN** a caller with `hearth.agents.admin` requests `/.well-known/agent.json?agent_id={agent_id}` for an existing agent
- **THEN** the card carries the agent's name, description, authentication schemes, capabilities and a `version`

#### Scenario: No agent named
- **WHEN** a caller requests `/.well-known/agent.json` without `agent_id`
- **THEN** the response is `400`

#### Scenario: The card hides secrets
- **WHEN** a card is served for an agent with a login and role assignments
- **THEN** it contains no credential hash and no permission list

#### Scenario: An unknown agent
- **WHEN** a caller requests the card for an `agent_id` that names no agent
- **THEN** the response is `404`

#### Scenario: An agent with an endpoint
- **WHEN** a caller fetches the Agent Card of an agent that has an `endpoint_url`
- **THEN** the card's `url` is that URL

#### Scenario: An agent without an endpoint
- **WHEN** a caller fetches the Agent Card of an agent that has no `endpoint_url`
- **THEN** the card has no `url` field

#### Scenario: An endpoint that is not https
- **WHEN** an agent is created or updated with an `endpoint_url` that is not an absolute `https` URL
- **THEN** the request is refused with `400`, and an empty `endpoint_url` on update clears the endpoint

### Requirement: Agent features are switched on by capability flags
The agent routes SHALL be mounted only when their `agent_auth.capabilities` flag is `true`. All three flags default to `false`.

| Flag | Routes |
|---|---|
| `agent_auth.capabilities.identity` | `/v1/agents/*`, `/.well-known/agent.json` |
| `agent_auth.capabilities.approval` | `/v1/approval-requests/*`, `/v1/tools/invoke` |
| `agent_auth.capabilities.advanced` | `/v1/aats/*`, `/v1/transaction-tokens/*`, `/v1/cross-realm-policies/*` |

#### Scenario: The identity flag is off
- **WHEN** Hearth runs with `agent_auth.capabilities.identity: false`
- **THEN** `/v1/agents` is not routed

### Requirement: Agent audit events carry the delegation context
Every audit event for an agent action MUST include these fields.

| Field | Type | Meaning |
|---|---|---|
| `actor` | String | The immediate actor, for example `agent:A`. |
| `on_behalf_of` | String, optional | The delegating principal, for example `user:U`. |
| `delegation_chain` | Array of strings | The full chain, for example `["user:U", "agent:A", "agent:B"]`. |
| `tool` | String, optional | The tool invoked, if any. |
| `approval_id` | String, optional | The approval request that authorized the action, if any. |
| `token_jti` | String | The `jti` of the token used for the action. |
| `dpop_jkt` | String, optional | The DPoP key thumbprint, if the token was sender-constrained. |

#### Scenario: A DPoP-bound exchange is audited
- **WHEN** a token exchange issues a DPoP-bound delegated token
- **THEN** the `AgentDelegation` event records `actor`, `on_behalf_of`, `token_jti` and `dpop_jkt`

#### Scenario: Regression — the delegation event lacks the chain
- **WHEN** a token exchange issues a token from a subject token whose `act` chain already names actor A
- **THEN** the `AgentDelegation` event's `delegation_chain` lists user U, actor A and the new actor, in order

#### Scenario: Regression — an allowed tool invocation has no context
- **WHEN** `POST /v1/tools/invoke` allows an invocation
- **THEN** the `AgentToolInvocation` event carries `actor`, `tool` and `token_jti`, and `dpop_jkt` when the token is DPoP-bound

### Requirement: Agent audit actions
The audit action set MUST include these agent actions.

| Action | Trigger |
|---|---|
| `AgentCreated` | Agent registered. |
| `AgentUpdated` | Agent metadata modified. |
| `AgentSuspended` | Agent suspended. |
| `AgentRevoked` | Agent permanently revoked. |
| `AgentDeleted` | Agent deleted (cascade). |
| `AgentDelegation` | Token issued through OBO or token exchange for an agent. |
| `AgentToolInvocation` | Agent invoked a tool. |
| `ApprovalRequested` | Agent requested human approval. |
| `ApprovalGranted` | Human approved an agent action. |
| `ApprovalDenied` | Human denied an agent action. |
| `AgentTokenRevoked` | Agent token revoked, manually or by a CAEP signal. |
| `CrossRealmTrustCreated` | Cross-realm trust policy created. |
| `CrossRealmTrustRevoked` | Cross-realm trust policy revoked. |

#### Scenario: An agent is created
- **WHEN** an operator creates an agent
- **THEN** an `AgentCreated` event is recorded for it

#### Scenario: A delegation token is revoked
- **WHEN** a user revokes a delegation
- **THEN** an `AgentTokenRevoked` event is recorded

### Requirement: Rate anomalies suspend the agent
Hearth SHALL count the requests that serve an agent: a sign-in and a token exchange with its login, a tool call with its token, an AAT that is issued to it or that it derives or validates, an AAT of it that an administrator validates or derives from, an approval request, and a transaction token that it requests or consumes. One request SHALL count once, before the AAT in it is checked. A validation by another agent or by a service SHALL NOT count for the agent of the AAT. Hearth SHALL suspend the agent when more of them arrive in 60 seconds, on one node, than `agent_auth.requests_per_minute` allows. The default SHALL be 1,000. Hearth counts in steps of 30 seconds, so a request MAY count for up to 90 seconds. The setting SHALL hold for every agent of the server, and `0` SHALL be refused at the start, so it cannot switch the suspension off. A request that fails to authenticate, or that a rate limiter refuses, SHALL NOT count, so a stranger cannot get an agent suspended. The request that passes the threshold SHALL be refused with `429` and `agent_rate_limit_exceeded`, and the suspension SHALL write one audit event. When an administrator reactivates the agent, its count SHALL start again. When Hearth suspends an agent because of its request rate, the agent SHALL enter the `Suspended` status, so every token-issuing path refuses it.

#### Scenario: An agent exceeds its threshold
- **WHEN** an agent exceeds its rate threshold and Hearth suspends it
- **THEN** its status is `Suspended`
- **AND** its next AAT validation or approval request is refused
- **AND** its next sign-in is refused

#### Scenario: Tool calls count on default settings
- **WHEN** an agent with a token makes more than 1,000 tool calls in 60 seconds, with no limit changed
- **THEN** the agent is suspended, one audit event says so, and its token is refused

#### Scenario: An administrator lifts the suspension
- **WHEN** an administrator reactivates the agent within those 60 seconds
- **THEN** the agent signs in again; a token issued in the second of the suspension is refused

#### Scenario: Wrong secrets do not suspend an agent
- **WHEN** more than 1,000 requests present a wrong client secret for an agent
- **THEN** the agent stays `Active`

#### Scenario: The operator sets another limit
- **WHEN** `agent_auth.requests_per_minute` is `50` and an agent sends 51 requests in 60 seconds
- **THEN** the last one is refused with `429`, and the agent is suspended

#### Scenario: Another agent validates an AAT
- **WHEN** an agent validates the AAT of another agent, or a string that is no AAT, more often than the limit
- **THEN** the agent that validates is suspended, and the other agent stays `Active`

### Requirement: An agent signs in like an app
Creating an agent SHALL create its login in the same write: an OAuth client whose UUID is the agent's UUID. The login SHALL allow the `client_credentials` and token-exchange grants and no other, and SHALL be a third-party client. It authenticates with one method at a time:

- a client secret that Hearth generates, returns exactly once and stores only as a hash. This is the default.
- `private_key_jwt`, when the create or update body carries `jwks`.

Setting `jwks` SHALL end the client secret, and issuing a client secret SHALL end the `jwks`. `POST /v1/agents/{agent_id}/login/secret` SHALL issue a new secret, end the previous one at once, and create the login of an agent that has none. It SHALL be refused for a revoked agent. A `jwks` of `null` in a change of a login SHALL be refused with `400`; at creation it counts as left out.

The audit event of a changed login SHALL name the caller and what changed: `scopes`, `token_exchange_clients`, `keys` or `secret`.

A token that the agent gets with its login carries `sub` = `client_<uuid>`, with the agent's UUID. When the agent is the actor of a token exchange, its status and its `max_delegation_depth` SHALL apply.

The routes that manage OAuth clients SHALL NOT change an agent's login, issue a secret for it, or delete it. They MAY delete a login whose agent no longer exists.

#### Scenario: Create an agent and sign in
- **WHEN** an operator creates an agent with the scope `docs:read`, and the agent presents the returned `client_id` and `client_secret` with `grant_type=client_credentials` and `scope=docs:read`
- **THEN** it gets an access token with the scope `docs:read`

#### Scenario: Sign in with a key
- **WHEN** an operator creates an agent with `jwks`
- **THEN** the response has no client secret
- **AND** the agent signs in with a `private_key_jwt` assertion

#### Scenario: A new secret
- **WHEN** an operator issues a new client secret for an agent
- **THEN** the old secret is refused and the new one works

#### Scenario: An agent is the actor of an exchange
- **WHEN** an agent with `max_delegation_depth` `1` exchanges a user's token whose `act` chain already holds one actor
- **THEN** the exchange is refused

#### Scenario: A suspended agent cannot take part in an exchange
- **WHEN** a suspended agent asks for a token exchange, or the subject token's `act` chain names it
- **THEN** the exchange is refused

#### Scenario: An app route names an agent's login
- **WHEN** an administrator updates, deletes or re-issues the secret of an agent's login through `/admin/applications`
- **THEN** the request is refused, and the login does not change

### Requirement: Agents switched off cannot sign in
While `agent_auth.capabilities.identity` is `false`, the token endpoint SHALL refuse the login of every agent with `invalid_client`, for its own token and as the actor of an exchange. The answer SHALL NOT name the reason; the log and the audit log SHALL. A start with agents in the store SHALL log one warning with their number. Tokens that were already issued run until they expire. A configuration that turns on `approval` or `advanced` without `identity` SHALL be refused at startup.

#### Scenario: Approvals without agents
- **WHEN** Hearth starts with `capabilities.approval: true` and `identity: false`
- **THEN** the start is refused, and the message names `agent_auth.capabilities.approval`

#### Scenario: An agent signs in while agents are off
- **WHEN** an agent presents its valid client secret while the capability is `false`
- **THEN** the answer is the same as for a wrong secret
- **AND** an audit event records the refusal

### Requirement: An agent on its own gets only its listed scopes
The operator SHALL list the scopes that an agent may ask for on its own. A listed scope that neither OpenID Connect, the realm nor one of its protected resources declares SHALL be refused with `400` when the agent or its login is written. `openid` and the other OpenID Connect scopes need to be listed like any other. An empty list SHALL mean that the agent gets no scope. A request without `scope` SHALL get a token without scopes. The token SHALL NOT carry roles, groups or permissions, whatever is assigned to the agent and whatever a listed scope bundles.

#### Scenario: A scope that is not listed
- **WHEN** an agent asks for a scope that its login does not list
- **THEN** the response is `invalid_scope`

#### Scenario: An empty list
- **WHEN** an agent with no listed scopes asks for `openid`
- **THEN** the response is `invalid_scope`
- **AND** a request without `scope` gets a token that carries no scope

#### Scenario: An agent holds an admin role
- **WHEN** an agent with an assigned role that holds `hearth.realm.admin` signs in on its own
- **THEN** its token carries no roles and no permissions, and the admin API refuses it

### Requirement: The agent's status decides at once
Agent status transitions MUST be `Active → Suspended → Active` (reversible) and `Active|Suspended → Revoked` (terminal). A revoked agent MUST NOT authenticate and MUST NOT be re-activated. Every status transition, and every deletion, MUST be refused on a realm that is not `Active`.

The agent's own record SHALL decide whether the agent signs in: the token endpoint SHALL refuse the login of an agent whose record is missing or not `Active`, whatever the login record says. Every change of an agent and of its login SHALL be one write of both records that fails when either changed meanwhile, on one node and in a cluster, and is then tried again on the new records. A deletion revokes the agent first, in such a write, and then removes the login and the agent; when it stops in between, the agent stays revoked, and the deletion can be repeated.

A suspension, a revocation and a deletion SHALL each end every token that the agent got before: its own access tokens, every delegated token whose `act` chain names it, its AATs, and the transaction tokens that it requested or is the target of. Token validation, introspection, `/userinfo`, tool calls and token exchange SHALL refuse them. While the agent is not `Active`, its tokens SHALL be refused by its state alone, whatever time they carry. A reactivation SHALL NOT bring them back: Hearth SHALL refuse every token issued up to 60 seconds after the suspension, the same clock tolerance that token validation uses, because the clocks of two nodes can differ. In those 60 seconds a reactivated agent SHALL get no new token: a proven sign-in, a token exchange and the creation of an AAT or a transaction token SHALL answer `503` with `temporarily_unavailable` and a `Retry-After` header that names the seconds to wait. A token exchange SHALL refuse a cut-off `actor_token` with `invalid_grant`. A tool call SHALL be refused unless every agent in the `act` chain is `Active`; a missing record counts as not active.

A restore SHALL NOT give an active login to an agent that the store holds as suspended or revoked.

#### Scenario: Suspend and reactivate
- **WHEN** an active agent is suspended and then reactivated
- **THEN** its status is `Suspended` after the first step and `Active` after the second

#### Scenario: Revocation is terminal
- **WHEN** an operator tries to reactivate a revoked agent
- **THEN** the request is refused, and the agent stays `Revoked`

#### Scenario: A transition in an archived realm
- **WHEN** an operator suspends, reactivates, revokes or deletes an agent in a realm that is not `Active`
- **THEN** the operation is refused

#### Scenario: A suspended or revoked agent cannot sign in
- **WHEN** an agent is suspended or revoked, and then presents its valid client secret to the token endpoint
- **THEN** the response is `invalid_client`
- **AND** an access token that it got before is no longer accepted

#### Scenario: A reactivated agent signs in again
- **WHEN** a suspended agent is reactivated
- **THEN** its client secret works again
- **AND** the tokens from before the suspension stay refused

#### Scenario: A reactivation right after the suspension
- **WHEN** an agent is suspended, is reactivated 10 seconds later, and signs in at once
- **THEN** the response is `503` with `Retry-After: 51`
- **AND** a sign-in after that time gets a token that is accepted

#### Scenario: A token from a node whose clock runs ahead
- **WHEN** a node that is 30 seconds ahead issued a token for an agent, and another node suspends and reactivates the agent
- **THEN** the token stays refused

#### Scenario: An agent in the middle of a chain is suspended
- **WHEN** a user's token is exchanged by agent A and the result by agent B, and A is then suspended
- **THEN** the token that B holds is refused

#### Scenario: Two nodes change one agent
- **WHEN** one node suspends or deletes an agent while another changes its scopes, its secret or its name
- **THEN** the agent cannot sign in afterwards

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

### Requirement: An agent can be made to prove its key
The bodies of `POST /v1/agents` and `PATCH /v1/agents/{agent_id}/login` SHALL take `dpop_bound_access_tokens`, and the answers with the login SHALL carry it. The default SHALL be `false`. While it is `true`, the token endpoint SHALL refuse the agent's sign-in and its token exchange without a valid DPoP proof, and SHALL bind each token to the key of the proof. A change SHALL NOT affect tokens that were already issued.

#### Scenario: No proof
- **WHEN** an agent with `dpop_bound_access_tokens` signs in with its valid secret and without a proof
- **THEN** it gets no token, and the answer is `invalid_dpop_proof`

#### Scenario: The default
- **WHEN** an agent is created without the field, and signs in without a proof
- **THEN** it gets a token

### Requirement: Each tool check is recorded
Each answer of `POST /v1/tools/invoke` to an authenticated caller SHALL write an audit event that names the caller, the user it acts for, the tool, the `jti` of the token, the delegation chain and whether the call was allowed. The events of one token exchange SHALL name the client that exchanged the token as their actor.

#### Scenario: A refused call
- **WHEN** an agent calls a tool that the user does not hold
- **THEN** the call is refused, and an `AgentToolInvocation` event names the agent, the user, the tool and the refusal

