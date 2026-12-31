## MODIFIED Requirements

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

## ADDED Requirements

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
