## MODIFIED Requirements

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
