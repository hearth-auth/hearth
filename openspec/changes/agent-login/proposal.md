## Why

An agent could be registered and given an API key, but no endpoint accepted the key, so an agent
could never sign in. Its status and its delegation depth had no effect on token exchange, because
the client that did the exchange was not the agent.

## What Changes

- Creating an agent also creates its login: an OAuth client with the same UUID. The agent signs in at
  the token endpoint with `client_credentials`, and can be the actor of a token exchange. It
  authenticates with a generated client secret or with `private_key_jwt`, as apps do.
- On its own, an agent gets only the scopes that the operator lists for it. An empty list means no
  scope. Its token never carries roles or permissions.
- Suspending or revoking an agent stops its login, and its tokens stop being accepted.
- Every request that serves an agent counts toward automatic suspension, at 1,000 in 60 seconds.
- While `agent_auth.capabilities.identity` is `false`, no agent can sign in.
- **BREAKING** The agent API keys are gone: `/v1/agents/{id}/credentials*` is no longer routed.

## Capabilities

### Modified Capabilities
- `agent-identity`: the login replaces the API keys.
- `rbac-admin-api`: the description of `hearth.agents.admin` names the logins.
- `performance-budgets`: the budget for API key verification is removed.
- `sdk-support-contract`: the README section names the login.

## Impact

An agent from before the upgrade has no login. `POST /v1/agents/{id}/login/secret` creates one, with
no scopes. Stored API keys are not used; deleting an agent still deletes them. An agent's login
counts toward the realm's `max_clients`.
