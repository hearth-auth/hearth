## ADDED Requirements

### Requirement: Audit search by agent and by tool
`GET /admin/audit` and the audit page, export and events API of the admin console SHALL accept `agent_id` and `tool`. `agent_id` SHALL match an event that names the agent as `actor` or `resource_id`, in `metadata.agent_id`, `metadata.actor` or `metadata.actor_sub`, or as any member of `metadata.delegation_chain`, with or without the prefixes `agt_` and `client_`. `tool` SHALL match `metadata.tool` exactly. The filters SHALL combine with the others, the row limits SHALL stay, and an `agent_id` that is no ID SHALL get `400`.

#### Scenario: An agent in the middle of a chain
- **WHEN** a token exchange records a chain in which the agent is neither the first nor the last member
- **THEN** a search for this agent returns the event

#### Scenario: An unreadable agent
- **WHEN** the search has `agent_id=mail-bot`
- **THEN** the response is `400`
