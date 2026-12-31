## MODIFIED Requirements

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
