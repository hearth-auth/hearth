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
