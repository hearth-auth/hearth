## MODIFIED Requirements

### Requirement: The approval request
An approval request SHALL be created only with a delegated token whose outermost actor is an active agent, or with the access token that a user gave a third-party application. The token MAY be issued for Hearth or for a registered resource. The token SHALL need approval for the tool; a tool that it may call directly, or that it denies, SHALL be refused. A token from a token exchange whose outermost actor is not an agent SHALL be refused. One application SHALL create at most 100 requests for one user in 24 hours, counted from the first of them, whatever became of them, and a further one SHALL be refused with `429`. Hearth SHALL take the agent or the application, the user and the delegation chain from the token. A body that names one of them SHALL be refused. An approval request MUST contain these fields.

| Field | Type | Meaning |
|---|---|---|
| `request_id` | UUID | Unique identifier. |
| `agent_id` | `AgentId` | The agent that asked: the token's outermost actor. |
| `client_id` | `ClientId`, optional | The third-party application that asked, instead of an agent. |
| `user_id` | `UserId` | The user that the agent acts for: the token's `sub`. |
| `tool` | String | The tool requested. |
| `action` | String | The specific action, for example `invoke`. |
| `parameters` | Object | The parameters of the call. |
| `context` | String, optional | The agent's own words: why it needs this. |
| `delegation_chain` | Array | The full delegation chain of the token. |
| `requested_at` | Timestamp | When the request was made. |
| `expires_at` | Timestamp | When the request expires if nobody acts. Default: 1 hour after `requested_at`. |
| `status` | `Pending`, `Approved`, `Denied` or `Expired` | Current state. |
| `decided_by` | Principal, optional | Who approved or denied. |

`parameters` SHALL be at most 16 KiB and `context` at most 2 KiB.

#### Scenario: Create a request
- **WHEN** an agent creates a request with a delegated token and without an expiry
- **THEN** it has status `Pending`, and `expires_at` is one hour after `requested_at`
- **AND** it names the token's user, agent and delegation chain

#### Scenario: An administrator asks
- **WHEN** a caller with `hearth.agents.admin` and a token without `act` creates a request
- **THEN** it is refused

#### Scenario: The body names a user
- **WHEN** an agent sends a `user_id` in the body
- **THEN** the request is refused

#### Scenario: A token for a registered resource
- **WHEN** an agent creates a request with a delegated token whose audience is a registered resource
- **THEN** the request is created, and the approved call works with the same token

#### Scenario: A third-party application asks
- **WHEN** a third-party application creates a request with the access token of a user who agreed to a scope with `tool.X.invoke_with_approval`, and the user approves
- **THEN** the application reads the capability token with an access token of that user, and the call works once

#### Scenario: The consent ends after the approval
- **WHEN** the user withdraws the consent, or the application is deleted or disabled, after the approval and before the call
- **THEN** the call is refused

#### Scenario: The user consents again
- **WHEN** the user approves a request of an application, withdraws the consent and gives it again
- **THEN** the old approval does not work, and the application must ask again

### Requirement: An approval issues a scoped capability token
An approved request MUST issue a capability token. Its TTL SHALL be configurable, with a default of 5 minutes and a maximum of 1 hour, counted from the decision. The token SHALL name the agent or the application, and the approval request; the request holds the user, the tool, the action and the parameters. Only the agent that asked SHALL get it, from `GET /v1/approval-requests/{id}` with its own login. An application that asked SHALL get it there with an access token that the same user gave it. One approval SHALL authorize one call, however many times the agent reads it.

At the call, Hearth SHALL check all of these before it records the approval as spent:

- the caller's token names the same user and has the same agent as its outermost actor;
- the tool, the action and the parameters are the approved ones;
- the agent and the user are active, and the delegation is not revoked;
- the agent was not suspended or revoked after the decision, and the application was not switched off after it;
- the user, at that moment, still holds a permission for the tool and holds no deny for it;
- for an application, the user has not withdrawn the consent since the decision, even if the user consented again.

#### Scenario: The default TTL
- **WHEN** a request is approved without a TTL
- **THEN** the capability token expires 5 minutes after the decision

#### Scenario: A TTL above the maximum
- **WHEN** a request is approved with a TTL of 2 hours
- **THEN** the capability token expires no later than 1 hour after the decision

#### Scenario: The token is used for another tool
- **WHEN** a capability token approved for `delete_email` is presented to invoke `send_email`
- **THEN** it is refused

#### Scenario: Other parameters
- **WHEN** the call carries a parameter that differs from the approved one, or one more or one less
- **THEN** it is refused, and the approval is not spent

#### Scenario: Another caller presents the token
- **WHEN** another agent, or the same agent for another user, presents a capability token
- **THEN** it is refused, and the approval is not spent

#### Scenario: Another agent reads the request
- **WHEN** an agent that did not ask reads an approved request
- **THEN** it is answered as not found

#### Scenario: The agent is suspended after the approval
- **WHEN** the agent is suspended and activated again between the approval and the call
- **THEN** the call is refused, and the agent must ask again

#### Scenario: The user loses the permission after the approval
- **WHEN** the user's permission for the tool is removed, or a deny is added, between the approval and the call
- **THEN** the call is refused

## ADDED Requirements

### Requirement: The user is told that a request waits
When an approval request is created and a mail server is configured, Hearth SHALL send the user of the request a mail with a link that leads through the sign-in of the realm to the approvals of the account area. The mail MUST NOT contain the name of the agent or the application, the tool, the parameters or the context, because the caller chooses them. Hearth SHALL send one user at most one such mail in 5 minutes, however many callers ask. In a cluster, requests that two nodes take at the same moment MAY send one mail each. A mail that cannot be sent SHALL NOT fail the request. The account page SHALL show how many requests wait for the user.

#### Scenario: A request waits
- **WHEN** an agent creates a request for a user
- **THEN** the user gets one mail with the link to the approvals
- **AND** the account page of the user says that one request waits

#### Scenario: Many requests
- **WHEN** ten requests for one user are created within 5 minutes
- **THEN** the user gets one mail
