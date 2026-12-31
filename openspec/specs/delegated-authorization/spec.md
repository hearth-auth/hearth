# delegated-authorization Specification

## Purpose
Token exchange (RFC 8693), scope attenuation across delegation, agent authority tokens (AATs), and the delegation chain.
## Requirements
### Requirement: A delegated token names both principals
A token issued by token exchange MUST encode both the delegating principal and the acting principal. Its `sub` SHALL be the subject token's `sub`. The token MUST carry the `act` (actor) claim of RFC 8693 §4.1. The `act` claim MUST be a JSON object that contains at least `sub`, the acting principal. The `act` claim MAY be nested for multi-hop delegation chains.

#### Scenario: One hop
- **WHEN** a client exchanges user U's access token
- **THEN** the issued token's `sub` is user U's
- **AND** it carries an `act` object with a `sub`

### Requirement: The actor token is the client's own access token
An `actor_token` SHALL be an access token that Hearth issued in the same realm to the exchanging client. A token exchange MAY carry one. When it does:

- its signature SHALL verify with the realm's signing key;
- it SHALL be an access token; a refresh token SHALL be refused;
- it SHALL NOT be expired;
- its `sub` SHALL be the authenticated client's own subject (`client_<uuid>`), so a client can present only its own token;
- it SHALL carry a `jti`, and each actor-token `jti` SHALL be accepted once.

Every failure SHALL be refused with `400 invalid_grant`.

#### Scenario: A reused actor token
- **WHEN** a client presents the same `actor_token` in two token exchanges
- **THEN** the second exchange is refused with `invalid_grant`

#### Scenario: Another client's token
- **WHEN** client A presents, as `actor_token`, an access token issued to client B
- **THEN** the exchange is refused with `invalid_grant`

#### Scenario: A refresh token as actor
- **WHEN** a client presents a refresh token as `actor_token`
- **THEN** the exchange is refused with `invalid_grant`

### Requirement: The token exchange grant
Hearth MUST implement the RFC 8693 token exchange grant, `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`. The `subject_token` MUST be the user's access token, which proves the user's identity and granted scopes. The `subject_token_type` MUST be `urn:ietf:params:oauth:token-type:access_token`. When an `actor_token` is sent, the `actor_token_type` MUST be `urn:ietf:params:oauth:token-type:jwt`. The resulting token MUST carry the `act` claim that records the delegation. The resulting token's lifetime MUST NOT exceed the subject token's remaining lifetime.

#### Scenario: A wrong subject token type
- **WHEN** an exchange sends `subject_token_type=urn:ietf:params:oauth:token-type:refresh_token`
- **THEN** the exchange is refused with `invalid_request`

#### Scenario: An expired subject token
- **WHEN** an exchange presents an expired `subject_token`
- **THEN** the exchange is refused with `invalid_grant`

#### Scenario: The lifetime is bounded
- **WHEN** an exchange presents a subject token with 60 seconds left
- **THEN** the issued token expires within 60 seconds

#### Scenario: Only the JWT actor token type is accepted
- **WHEN** an exchange sends an `actor_token` with `actor_token_type=urn:ietf:params:oauth:token-type:access_token`, or with no `actor_token_type`
- **THEN** the exchange is refused with `invalid_request`

### Requirement: Token exchange authenticates the client
Both token endpoints, `POST /token` (realm from the `X-Realm-ID` header) and `POST /realms/{realm}/token` (realm from the path), MUST require the caller to authenticate as a registered client before the exchange is processed. The caller MAY authenticate with HTTP Basic (`Authorization: Basic base64(client_id:client_secret)`), with `client_id` and `client_secret` in the form body, or with a `client_assertion`. A request with no client credentials, or with credentials that match no registered client, MUST be refused with `401 invalid_client`.

#### Scenario: No client credentials
- **WHEN** a token-exchange request carries no client credentials
- **THEN** the response is `401` with `invalid_client`

#### Scenario: A wrong client secret
- **WHEN** a token-exchange request carries a wrong `client_secret`
- **THEN** the response is `401`

#### Scenario: The path-realm endpoint
- **WHEN** a token-exchange request to `POST /realms/{realm}/token` carries no client credentials
- **THEN** the response is `401`

#### Scenario: HTTP Basic
- **WHEN** a confidential client posts a token exchange with HTTP Basic credentials
- **THEN** the client is authenticated, and the exchange is processed

### Requirement: Delegated scope is an intersection
The scope of a token issued by token exchange MUST be the intersection of three sets:

- the subject token's scope (what the user granted);
- the actor's ceiling: the `actor_token`'s `scope` claim, where a missing claim is an empty set; when no `actor_token` is sent, the subject token's scope;
- the requested `scope`, when one is given.

An `actor_token` whose `scope` claim is empty or missing SHALL allow nothing. If the intersection is empty, the request MUST be refused with `invalid_scope`. The check MUST run at token issuance, not at resource access, so a bad request fails fast. Resource servers SHOULD also check scopes at access time, for defense in depth.

#### Scenario: The request narrows the scope
- **WHEN** the subject token holds `mcp:tools:invoke mcp:tools:list`, the actor token holds both, and the request asks for `mcp:tools:invoke`
- **THEN** the issued token's scope is `mcp:tools:invoke`

#### Scenario: The actor's ceiling narrows the scope
- **WHEN** the subject token holds `mcp:tools:invoke email` and the actor token's `scope` is `mcp:tools:invoke`
- **THEN** the issued token's scope is `mcp:tools:invoke`

#### Scenario: An actor token with an empty scope
- **WHEN** the actor token's `scope` claim is the empty string, or the actor token has no `scope` claim
- **THEN** the request is refused with `invalid_scope`

#### Scenario: Nothing is left
- **WHEN** the three sets have no scope in common
- **THEN** the request is refused with `invalid_scope`

### Requirement: Delegation chains nest the `act` claim
Hearth MUST support multi-hop delegation, where a delegated token is exchanged again. Each exchange SHALL add one `act` level: the new `act.sub` is the new actor, and the subject token's `act` claim moves inside it. The outermost `act.sub` SHALL be the immediate actor. The inner `act` claims SHALL record the delegation history.

```
{
  "sub": "{user U}",
  "act": {
    "sub": "{actor B}",
    "act": { "sub": "{actor A}" }
  }
}
```

#### Scenario: Two hops
- **WHEN** actor A's delegated token for user U is exchanged again by actor B
- **THEN** the result has `sub` user U, `act.sub` actor B, and `act.act.sub` actor A

### Requirement: Every delegation hop attenuates
Delegation depth MUST be bounded. A token exchange that would make the `act` chain deeper than the configured act-chain ceiling (`security.max_act_chain_depth`, default `3`), the ceiling that token validation also applies, MUST be refused with `invalid_grant`. When the actor is a registered agent, the bound is the lower of the ceiling and the agent's `max_delegation_depth`. Each hop MUST attenuate scope: the resulting token's scope MUST be a subset of the parent token's scope. Scope can only narrow, never widen. Each hop MUST attenuate lifetime: the resulting token's expiry MUST NOT exceed the parent token's expiry.

#### Scenario: The depth ceiling is reached
- **WHEN** a client exchanges a subject token whose `act` chain is already as deep as the act-chain ceiling
- **THEN** the exchange is refused with `invalid_grant`

#### Scenario: A hop asks for more scope
- **WHEN** a hop requests a scope its parent token does not hold
- **THEN** the issued token does not hold that scope, or the request is refused with `invalid_scope` when nothing is left

#### Scenario: A hop cannot outlive its parent
- **WHEN** a hop exchanges a parent token that expires in 30 seconds
- **THEN** the issued token expires no later than the parent

### Requirement: Every delegation is audited with its chain
Hearth MUST record the delegation chain in the audit log for every token issued through OBO or token exchange. The event SHALL be `AgentDelegation`.

#### Scenario: An exchange is audited
- **WHEN** a client exchanges user U's access token
- **THEN** an `AgentDelegation` event names the actor, user U as `on_behalf_of`, and the issued token's `jti`

#### Scenario: Regression — the event lacks the chain
- **WHEN** a client exchanges a token whose `act` chain already names actor A, for user U
- **THEN** the `AgentDelegation` event records the full chain: user U, actor A, then the new actor

#### Scenario: Regression — a failed audit write still issues a token
- **WHEN** the `AgentDelegation` audit event cannot be written
- **THEN** no token is issued, and the exchange reports failure

### Requirement: Each delegation is recorded
Each token exchange SHALL store a delegation record that names the user, the actor, the granted scope, the time of issuance, and an expiry equal to the issued token's `exp`.

#### Scenario: A delegation record is stored
- **WHEN** a client exchanges user U's access token
- **THEN** user U's active delegations list the actor, the granted scope, the time and the expiry

### Requirement: Users can view and revoke agent delegations
A signed-in user MUST be able to view and revoke their active delegations. `GET /ui/consent/delegations` SHALL show one row for each actor, with the name of the agent or application, all scopes of its active delegations, the time of the first grant and the last expiry. `POST /ui/consent/delegations/actors/{client_id}/revoke` SHALL revoke every active delegation of that actor. `POST /ui/consent/delegations/{delegation_id}/revoke` SHALL revoke one delegation. Revoking a delegation MUST immediately invalidate every token issued under it.

After a user revokes an actor, a token exchange by that actor for that user MUST be refused with `invalid_grant` when the subject token comes from a sign-in that is not later than the revoke. A refresh of tokens is not a new sign-in. The sign-in time SHALL be the start of the grant that the subject token belongs to, or, without one, the start of its session, or, without one, its `iat`. Hearth SHALL keep the revoke until the user is deleted or revokes the same actor again. The page SHALL say what a revoke does.

#### Scenario: A user lists delegations
- **WHEN** an actor holds two active delegations of a signed-in user, with different scopes, and the user opens `/ui/consent/delegations`
- **THEN** the page shows one row with the name of the actor and the scopes of both

#### Scenario: A user revokes a delegation
- **WHEN** a user revokes a delegation
- **THEN** the access token issued under it fails validation and introspects `active: false` on its next use
- **AND** an `AgentTokenRevoked` event is recorded

#### Scenario: Revoking a delegation revokes onward exchanges
- **WHEN** a delegated token was exchanged onward before the user revokes its delegation
- **THEN** the onward token also fails validation and introspects `active: false`

#### Scenario: A revoked actor tries again after a refresh
- **WHEN** a user revokes an actor, the application refreshes its tokens, and the actor exchanges the new access token
- **THEN** the exchange is refused with `invalid_grant`

#### Scenario: The user signs in to the application again
- **WHEN** the user signs in to the application after the revoke and the actor exchanges a token of the new sign-in
- **THEN** a delegated token is issued

#### Scenario: A revoke during an exchange
- **WHEN** a user revokes an actor while an exchange of that actor is running
- **THEN** the exchange is refused, or its token is revoked

### Requirement: Attenuating Authorization Tokens
An Attenuating Authorization Token (AAT) SHALL be a JWT that Hearth signs with the realm's key, with JOSE `typ` `aat+jwt`, and that can be narrowed but never widened. Hearth SHOULD support AATs per draft-niyikiza-oauth-attenuating-agent-tokens. A root AAT SHALL be issued through `POST /v1/aats` for an `Active` agent only, with a lifetime of at most 1 hour. An AAT SHALL carry these claims.

| Claim | Type | Meaning |
|---|---|---|
| `tools` | Array of tool permission objects | Allowed tool invocations, with argument constraints. |
| `aat_parent` | String (a `jti`) | The parent token this AAT was derived from. |
| `aat_chain` | Array of `jti` strings | The ordered token IDs of the attenuation chain. |

A tool permission object SHALL have these fields.

| Field | Type | Meaning |
|---|---|---|
| `tool` | String (tool URI) | The tool the permission applies to. |
| `actions` | Array of strings | Allowed actions, for example `invoke`, `list`, `describe`. |
| `constraints` | Object, optional | Argument-level constraints, for example `{"max_results": 100}`. |

#### Scenario: A derived AAT records its lineage
- **WHEN** a child AAT is derived from a root AAT
- **THEN** the child's `aat_parent` is the root's `jti`
- **AND** its `aat_chain` lists the root's `jti` and then its own

#### Scenario: A long root lifetime
- **WHEN** a root AAT is requested with a lifetime of 2 hours
- **THEN** the issued AAT expires no later than 1 hour after issuance

### Requirement: An AAT derivation only narrows
A child AAT MUST NOT add tools, widen constraints, extend its lifetime or add scopes. Hearth SHALL derive a child only on request, through `POST /v1/aats/derive`, from an agent with its own token or from a holder of `hearth.agents.admin`; Hearth signs the child with the realm's key. When the parent is bound to a DPoP key, the token of the agent MUST be bound to the same key. The child MUST have the same or fewer `tools` entries than the parent, and the same or fewer actions per tool. The child MUST have the same or narrower `constraints` for each tool. The child MUST have the same or a shorter lifetime (`exp`). The child MUST have the same or fewer scopes. When the parent has an audience, the child MUST have the same one, and a request for another SHALL be refused. A derivation SHALL be refused when the parent's `aat_chain` already holds 5 entries.

#### Scenario: A child adds a tool
- **WHEN** a child AAT lists a tool its parent does not list
- **THEN** the child is refused

#### Scenario: A child loosens a numeric constraint
- **WHEN** the parent allows `{"max_results": 100}` and the child claims `{"max_results": 500}`
- **THEN** the child is refused

#### Scenario: A child adds a scope
- **WHEN** a child AAT lists a scope its parent does not hold
- **THEN** the child is refused

#### Scenario: A child outlives its parent
- **WHEN** a child AAT asks for a lifetime beyond its parent's `exp`
- **THEN** the child's `exp` is no later than the parent's

#### Scenario: The chain is full
- **WHEN** a derivation is requested from an AAT whose `aat_chain` holds 5 entries
- **THEN** the derivation is refused

#### Scenario: A child AAT keeps every parent constraint
- **WHEN** the parent constrains `search_files` with `{"max_results": 100, "folder": "inbox"}`, and a child lists `search_files` with no constraints, or with only `{"max_results": 50}`
- **THEN** the child is refused

#### Scenario: A child for another audience
- **WHEN** an AAT is only for one MCP server, and a derivation asks for another audience
- **THEN** the derivation is refused, also with the token of an administrator

### Requirement: An AAT is validated along its whole chain
Hearth MUST validate the full attenuation chain when an AAT is presented. Validation MUST verify that each `aat_parent` exists in the chain, that each child's permissions are a subset of its parent's, and that no link of the chain has been revoked. Revoking any token in the chain MUST invalidate all its descendants. Chain validation SHOULD be optimized for the common depth of 1–2.

#### Scenario: The root is revoked
- **WHEN** a root AAT is revoked and a child derived from it is presented
- **THEN** the child fails validation

#### Scenario: Validation checks every chain link
- **WHEN** an AAT signed with the realm key is presented whose `aat_chain` does not contain its `aat_parent`, or whose tools exceed its parent's
- **THEN** validation fails

### Requirement: Agent discovery
Hearth MUST expose an agent registry API: `GET /v1/agents?capability={uri}&status=active`. Agent Cards SHALL serve as the discovery document for individual agents.

#### Scenario: Find agents by capability
- **WHEN** a caller requests `GET /v1/agents?capability=urn:hearth:capability:email:send&status=active`
- **THEN** only active agents that declare that capability are returned

### Requirement: Cross-realm trust policies
A cross-realm trust policy MUST name the system realm as its source, a target realm and the allowed capabilities. A policy whose source is a tenant realm SHALL be refused. An administrator of the target realm, with `hearth.realm.admin`, SHALL create it with `POST /v1/cross-realm-policies`, list and read policies with `GET /v1/cross-realm-policies` and `GET /v1/cross-realm-policies/{id}`, and delete one with `DELETE /v1/cross-realm-policies/{id}`. Listing and reading need `hearth.agents.admin` instead. A policy MAY carry an expiry; once the expiry passes, the policy permits nothing. While a stored policy names the system realm, expired or not, only an unexpired policy that allows the capability SHALL permit an operation of the system realm, in the admin API and in the console, also when the realm is named in a form and not in the address. A backup SHALL contain the policies of a realm. A restore MUST NOT add a policy that permits the operators to a realm that has a policy which names the system realm. While a realm has a policy that names the system realm, an operator of the system realm SHALL create or delete a policy of this realm, or restore an archive into it, only with a token made on the server by `hearth admin token`; every other token SHALL be refused with `403` and `realm_limits_operators`. A policy limits the administration of the realm, not tasks of the whole server such as backups, the configuration file and the cluster. Cross-realm trust policies MUST be auditable: creating a policy SHALL record `CrossRealmTrustCreated`, and deleting one SHALL record `CrossRealmTrustRevoked`.

#### Scenario: Create a policy
- **WHEN** a target-realm administrator creates a policy for the system realm with two capabilities and a 24-hour expiry
- **THEN** the policy records the source realm, the target realm, both capabilities and the expiry
- **AND** a `CrossRealmTrustCreated` event is recorded

#### Scenario: An expired policy
- **WHEN** a cross-realm request arrives after its policy's expiry
- **THEN** the policy does not permit it

#### Scenario: A tenant realm as source
- **WHEN** a policy names another tenant realm as source
- **THEN** it is refused, and nothing is stored

#### Scenario: A realm limits the operators
- **WHEN** an administrator of a realm creates a policy without `hearth.admin`, and an operator then opens the realm in the console or changes it through the API
- **THEN** both answer `403`

#### Scenario: An operator lifts the limit
- **WHEN** an operator deletes or adds a policy of that realm with a token from a sign-in
- **THEN** it is refused with `realm_limits_operators`, and the policies do not change
- **AND** the same call with a token made on the server by `hearth admin token` works

#### Scenario: An administrator of agents alone
- **WHEN** a holder of `hearth.agents.admin` without `hearth.realm.admin` creates or deletes a policy
- **THEN** it is refused, and the policies do not change

#### Scenario: A backup from before the limit
- **WHEN** a realm limits the operators, and an archive with a policy that permits them is restored into it
- **THEN** the operators stay limited

#### Scenario: An operator restores a former administrator
- **WHEN** a realm limits the operators, and an operator restores an archive into it with a token from a sign-in
- **THEN** the restore is refused with `realm_limits_operators`, and nothing in the realm changes

### Requirement: Transaction tokens
A transaction token MUST be single-use, bound to one transaction ID. Hearth SHOULD support short-lived, non-replayable transaction tokens for single agent-to-agent transactions, per draft-oauth-transaction-tokens-for-agents. A transaction token MUST expire within 60 seconds. It MUST include `txn` (the transaction ID, 1 to 256 bytes), `sub` (the requesting agent), `aud` (the target agent) and `act` (the delegation context, when acting for a user). An agent SHALL issue one with its own token, or with a delegated token issued for Hearth; `act` SHALL then come from that token, and a body that names it SHALL be refused. The token MUST end when the token it was made from ends. Only the agent in `aud` SHALL consume it, with its own token. A holder of `hearth.agents.admin` MAY issue and consume one for an agent. Hearth MUST track the `txn` claim to prevent replay: until 24 hours after the `exp` of the token, Hearth MUST refuse another token for the same `txn` in the same realm. After that time the `txn` MAY get a new token, whether or not the cleanup has run, and the cleanup SHALL delete the record of it. Deleting the record MUST NOT make a token usable again.

#### Scenario: A token is consumed twice
- **WHEN** a transaction token is consumed, and then consumed again
- **THEN** the second consumption is refused

#### Scenario: A transaction ID is reused
- **WHEN** a second transaction token is requested for a `txn` whose last token expired less than 24 hours ago or is still valid
- **THEN** the request is refused

#### Scenario: A transaction ID after 24 hours
- **WHEN** 24 hours have passed since the `exp` of the last token for a `txn`, and several tokens are requested for it at the same time
- **THEN** exactly one request gets a token
- **AND** the earlier token stays refused

#### Scenario: The lifetime
- **WHEN** a transaction token is issued
- **THEN** its `exp` is at most 60 seconds after its `iat`

#### Scenario: Another agent consumes the token
- **WHEN** an agent that is not in `aud` consumes a transaction token with its own token
- **THEN** it is refused, and the agent in `aud` can still consume it

#### Scenario: The delegation ends
- **WHEN** an agent issues a transaction token for a user, and the user revokes the delegation before it is consumed
- **THEN** the consumption is refused

### Requirement: Token exchange issues access tokens only
The token exchange grant SHALL accept a request without `requested_token_type`, or with
`urn:ietf:params:oauth:token-type:access_token`. It SHALL refuse every other value with
`400 invalid_request` and issue no token.

#### Scenario: A client asks for a refresh token
- **WHEN** an exchange names `requested_token_type=urn:ietf:params:oauth:token-type:refresh_token`
- **THEN** the answer is `400` with `error=invalid_request`
- **AND** no token is issued

### Requirement: An application decides who exchanges its tokens
A client SHALL be able to exchange an access token that was issued to itself. For a token that was issued to another client, the client MUST be listed in `token_exchange_clients` of that other client, or the exchange MUST be refused with `unauthorized_client`. The list SHALL be empty by default. An agent is listed by its agent ID. A delegated token belongs to its immediate actor (the outermost `act.sub`). A subject token that names no client MUST be refused with `invalid_grant`.

#### Scenario: A client that is not listed
- **WHEN** a client exchanges a token that was issued to an application with an empty `token_exchange_clients`
- **THEN** the exchange is refused with `unauthorized_client`

#### Scenario: A listed client
- **WHEN** the application lists the client and the client exchanges the same token
- **THEN** a delegated token is issued

#### Scenario: A delegated token is exchanged by another client
- **WHEN** client B exchanges a delegated token of client A, and A does not list B
- **THEN** the exchange is refused with `unauthorized_client`

### Requirement: A scope is resolved again for a new target
When the exchange names a target that the subject token is not for, each scope SHALL be resolved again at that target. A scope that the target does not define SHALL be left out. If no scope is left, the exchange MUST be refused with `invalid_scope`. For a third-party application, the user MUST have consented to the scopes at that target, or the exchange MUST be refused with `invalid_grant`.

#### Scenario: The target defines the scope with fewer permissions
- **WHEN** `tools` holds `tool.mail.invoke` and `tool.read.invoke` in the realm, and only `tool.read.invoke` at the target
- **THEN** the token for the target holds `tool.read.invoke` and not `tool.mail.invoke`

#### Scenario: The target does not define the scope
- **WHEN** the only scope of the exchange is not defined at the target
- **THEN** the exchange is refused with `invalid_scope`

### Requirement: A revoked delegation is not made again from the same token
After a user revokes a delegation, an exchange of the same subject token by the same actor MUST be refused with `invalid_grant`.

#### Scenario: The actor tries again
- **WHEN** a user revokes a delegation and the actor exchanges the same subject token again
- **THEN** the exchange is refused with `invalid_grant`

### Requirement: A revoked delegation stays revoked
A revoked delegation SHALL be kept until the subject token it was made from has expired. Until then, the server SHALL refuse a token exchange by the same actor with that subject token.

#### Scenario: Exchange after the delegated token expired
- **WHEN** a user revoked a delegation, the delegated token has expired, and the actor exchanges the same subject token again
- **THEN** the server refuses with `invalid_grant`

### Requirement: An agent uses AATs with its own login
`POST /v1/aats` SHALL accept an agent's own token and a delegated token whose outermost actor is an agent. The AAT SHALL be for that agent; a body that names another agent SHALL be refused. The scopes of the AAT MUST be scopes of the token, and the token MUST allow each of its tools without an approval. An AAT made from a token for a registered resource MUST have that resource as its audience. An AAT made from a DPoP-bound token MUST be bound to the same key. Hearth SHALL refuse the AAT and everything derived from it as soon as the token it was made from is no longer valid, or no longer allows a tool of the AAT. Hearth SHALL refuse an AAT whose claims have more than 16 KiB.

`POST /v1/aats/validate` SHALL accept the own token of an agent or a service that was issued for Hearth. `DELETE /v1/aats/{jti}` SHALL accept the own token of an agent for its own AATs, and answer `404` for every other. A holder of `hearth.agents.admin` MAY do all of this for any agent.

#### Scenario: A scope that the token does not hold
- **WHEN** an agent asks for an AAT with a scope that its token does not hold
- **THEN** it is refused

#### Scenario: The user revokes the delegation
- **WHEN** an agent made an AAT from a delegated token, and the user revokes the delegation
- **THEN** the AAT and everything derived from it fail validation

#### Scenario: Another agent's AAT
- **WHEN** an agent revokes an AAT that belongs to another agent
- **THEN** the answer is `404`, and the AAT stays valid

### Requirement: Audit search by agent and by tool
`GET /admin/audit` and the audit page, export and events API of the admin console SHALL accept `agent_id` and `tool`. `agent_id` SHALL match an event that names the agent as `actor` or `resource_id`, in `metadata.agent_id`, `metadata.actor` or `metadata.actor_sub`, or as any member of `metadata.delegation_chain`, with or without the prefixes `agt_` and `client_`. `tool` SHALL match `metadata.tool` exactly. The filters SHALL combine with the others, the row limits SHALL stay, and an `agent_id` that is no ID SHALL get `400`.

#### Scenario: An agent in the middle of a chain
- **WHEN** a token exchange records a chain in which the agent is neither the first nor the last member
- **THEN** a search for this agent returns the event

#### Scenario: An unreadable agent
- **WHEN** the search has `agent_id=mail-bot`
- **THEN** the response is `400`

