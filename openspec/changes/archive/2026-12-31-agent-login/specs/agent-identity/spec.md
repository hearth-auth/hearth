## MODIFIED Requirements

### Requirement: An agent is its own entity type
Hearth SHALL model an agent as an entity type separate from users. An agent SHALL have its own identity lifecycle, capability declarations and audit trail, and a login of its own (see "An agent signs in like an app"). Every agent MUST belong to exactly one realm.

#### Scenario: An agent is created
- **WHEN** an operator creates an agent in a realm
- **THEN** the agent has its own identifier, a UUID, which the agent API returns bare
- **AND** it is not listed as a user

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

### Requirement: Rate anomalies suspend the agent
Hearth SHALL count the requests that serve an agent: a sign-in and a token exchange with its login, a tool call with its token, an AAT that is issued, derived or validated for it, an approval request, and a transaction token that it requests or consumes. Hearth SHALL suspend the agent when more than 1,000 of them arrive in 60 seconds, on one node. A request that fails to authenticate, or that a rate limiter refuses, SHALL NOT count, so a stranger cannot get an agent suspended. The request that passes the threshold SHALL be refused with `429` and `agent_rate_limit_exceeded`, and the suspension SHALL write one audit event. When an administrator reactivates the agent, its count SHALL start again. When Hearth suspends an agent because of its request rate, the agent SHALL enter the `Suspended` status, so every token-issuing path refuses it.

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

## ADDED Requirements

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

## REMOVED Requirements

### Requirement: Agent status transitions
**Reason**: "The agent's status decides at once" replaces it and keeps its scenarios, except "A revoked agent's key does not verify": agents have no API keys any more.
**Migration**: None.

### Requirement: Agent API keys
**Reason**: No endpoint accepted them. An agent signs in with its login.
**Migration**: Issue a client secret with `POST /v1/agents/{agent_id}/login/secret`.
