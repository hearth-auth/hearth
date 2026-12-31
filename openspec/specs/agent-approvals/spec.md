# agent-approvals Specification

## Purpose
Human-in-the-loop approval of agent actions: the approval lifecycle, approvers, capability tokens, and continuous access evaluation.
## Requirements
### Requirement: Approval-required permissions start a human-in-the-loop flow
Hearth MUST support step-up authorization in which a human approves before an agent may proceed. The `tool.{name}.invoke_with_approval` permission SHALL start the flow:

1. The agent's delegated token carries `tool.X.invoke_with_approval` but not `tool.X.invoke`.
2. The agent creates an approval request with that token.
3. The user that the agent acts for sees the request in the account area, and grants or denies it.
4. When it is granted, the agent reads the request with its own login and gets a capability token.
5. The agent calls `POST /v1/tools/invoke` with its delegated token, the capability token in `X-Capability-Token`, and the approved parameters.

At `POST /v1/tools/invoke`, an invocation that needs approval SHALL be refused unless the capability token is valid for it.

#### Scenario: Invocation without approval
- **WHEN** a caller whose token carries `tool.delete_email.invoke_with_approval` and not `tool.delete_email.invoke` asks to invoke `delete_email` without an `X-Capability-Token` header
- **THEN** the invocation is refused as approval-required

#### Scenario: The direct grant wins over the approval grant
- **WHEN** a token carries both `tool.delete_email.invoke` and `tool.delete_email.invoke_with_approval`
- **THEN** the invocation is allowed without a capability token

#### Scenario: The approved call works once
- **WHEN** a user delegates to an agent, the agent asks, the user approves, and the agent makes the call twice
- **THEN** the first call is authorized, and the second is refused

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

### Requirement: Approval policies are permissions
Realms MUST be able to configure approval policies per tool and per agent. Each policy SHALL be expressed as a permission in a role.

| Policy | Behavior | Expressed as |
|---|---|---|
| `auto_approve` | Invocation needs no human approval. | `tool.{name}.invoke` |
| `require_approval` | Invocation needs human approval. | `tool.{name}.invoke_with_approval` |
| `deny` | Invocation is never allowed, whatever is approved. | `tool.{name}.deny`, which takes precedence over `invoke` |

Policies SHOULD support risk-based configuration, so different tools get different policies by sensitivity.

#### Scenario: A denied tool cannot be approved into use
- **WHEN** a caller's token carries `tool.wire_funds.deny` and the caller presents a capability token for `wire_funds`
- **THEN** the invocation is denied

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

### Requirement: An expired request counts as denied
An expired approval request MUST be treated as denied. It SHALL be neither approved nor denied afterwards. To retry, the agent MUST create a new request.

#### Scenario: Approve after expiry
- **WHEN** an approver tries to approve a request after its `expires_at`
- **THEN** no capability token is issued

#### Scenario: Deny after expiry
- **WHEN** an approver tries to deny a request after its `expires_at`
- **THEN** the denial is refused, and the status stays `Expired`

#### Scenario: An expired request is read or listed
- **WHEN** a client reads or lists a request whose `expires_at` has passed without a decision
- **THEN** its status is `Expired`, and `GET /v1/approval-requests?status=expired` lists it

### Requirement: Approval status transitions are atomic
An approval request's status transition MUST be atomic, by compare-and-swap or a conditional write. Only `Pending → Approved` and `Pending → Denied` SHALL be legal.

#### Scenario: Two approvers race
- **WHEN** two approvers approve the same pending request at the same time
- **THEN** exactly one capability token is issued
- **AND** the other approval is refused as not pending

#### Scenario: Deny after approve
- **WHEN** an approver denies a request that is already `Approved`
- **THEN** the denial is refused, and the status stays `Approved`

### Requirement: Signal-triggered actions are audited with their signal
Every action triggered by a risk signal MUST be recorded in the audit log, with the triggering signal as context.

#### Scenario: A signal-triggered action is recorded
- **WHEN** Hearth takes an action because of a risk signal
- **THEN** the action's audit event names that signal

#### Scenario: Regression — rate suspension is audited without its signal
- **WHEN** the rate monitor suspends an agent
- **THEN** the `AgentSuspended` event names the rate signal as its cause, and a failure to suspend or to write the event is reported rather than ignored

### Requirement: The user or an agent administrator decides
The user named in the request SHALL list, read, approve and deny it, with the user's own sign-in. A principal that holds `hearth.agents.admin` in the whole realm, not only in one organization, SHALL do so for every request of the realm. A token that carries `act`, a token issued to a client or an agent, and a token that a user got through a third-party app, SHALL never decide. The answer to an approver SHALL carry the new status and no capability token.

#### Scenario: The user approves
- **WHEN** the user in a pending request approves it
- **THEN** the request is `Approved`, `decided_by` names the user, and the answer carries no capability token

#### Scenario: Another user
- **WHEN** a user without `hearth.agents.admin` reads or decides a request that names another user
- **THEN** it is answered as not found, and the request stays `Pending`

#### Scenario: The agent decides
- **WHEN** an agent sends an approval with its own token or with a delegated token of an administrator
- **THEN** it is refused, and the request stays `Pending`

#### Scenario: An administrator of one organization
- **WHEN** a user who holds `hearth.agents.admin` only in one organization decides a request that names another user
- **THEN** it is answered as not found, and the request stays `Pending`

#### Scenario: A third-party app decides
- **WHEN** a third-party app sends an approval with the token of the user in the request
- **THEN** it is refused, and the request stays `Pending`

### Requirement: Parameters are compared by value
Hearth SHALL compare parameters by value: the order of keys and white space do not matter, `1` and `1.0` are equal, and strings compare code point by code point without normalization. Hearth SHALL refuse parameters with a duplicate key at any depth, with a number outside ±(2^53 − 1), or nested deeper than 16 levels, both in a request and in a call.

#### Scenario: The same value in another form
- **WHEN** `{"a":1,"b":2}` was approved and the call carries `{"b":2.0,"a":1}`
- **THEN** the call is authorized

#### Scenario: A duplicate key
- **WHEN** a request or a call carries `{"to":"a","to":"b"}`
- **THEN** it is refused

#### Scenario: A large number
- **WHEN** a request carries the integer 9007199254740993
- **THEN** it is refused, because its value would be rounded

### Requirement: The approver sees exactly what the approval covers
The approval page SHALL show the agent, the user, the tool, the action, the expiry and every parameter. It SHALL show control characters and text-direction characters as visible escapes. A value that is cut SHALL carry a clear mark and a control that opens it in full. The agent's `context` SHALL be labelled as the agent's own words and stand apart from the parameters.

#### Scenario: A hidden character
- **WHEN** a parameter contains U+202E
- **THEN** the page shows `\u{202e}` in its place

#### Scenario: A long value
- **WHEN** a parameter is longer than the page shows
- **THEN** the page marks the cut, and the user can open the whole value

### Requirement: Decisions name who asked and who decided
The audit records of a request and of a decision SHALL name the agent, the user, the tool and the approval request. The record of a decision SHALL name the principal that decided as its actor.

#### Scenario: A user approves
- **WHEN** user U approves a request of agent A
- **THEN** the `ApprovalGranted` event has U as its actor and names A

### Requirement: An ended request is kept for 90 days
An approval request SHALL be kept for 90 days after it was approved or denied, or, when nobody answered, after its `expires_at`. After that time the cleanup SHALL delete it. The record that a capability token was used SHALL NOT be deleted before the approval request itself. A capability token whose approval request does not exist SHALL be refused.

#### Scenario: A decided request
- **WHEN** 90 days have passed since a request was denied
- **THEN** the cleanup deletes it, and the list of requests no longer shows it

#### Scenario: A used capability token after the cleanup
- **WHEN** a capability token that was used is presented again after the cleanup ran
- **THEN** it is refused

### Requirement: The user is told that a request waits
When an approval request is created and a mail server is configured, Hearth SHALL send the user of the request a mail with a link that leads through the sign-in of the realm to the approvals of the account area. The mail MUST NOT contain the name of the agent or the application, the tool, the parameters or the context, because the caller chooses them. Hearth SHALL send one user at most one such mail in 5 minutes, however many callers ask. In a cluster, requests that two nodes take at the same moment MAY send one mail each. A mail that cannot be sent SHALL NOT fail the request. The account page SHALL show how many requests wait for the user.

#### Scenario: A request waits
- **WHEN** an agent creates a request for a user
- **THEN** the user gets one mail with the link to the approvals
- **AND** the account page of the user says that one request waits

#### Scenario: Many requests
- **WHEN** ten requests for one user are created within 5 minutes
- **THEN** the user gets one mail

