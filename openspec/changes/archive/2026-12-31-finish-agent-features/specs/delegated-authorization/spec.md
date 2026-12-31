## ADDED Requirements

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

## MODIFIED Requirements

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
