## Why

An agent went on working after its owner was disabled, and no route gave it a new owner. A trust policy
for the system realm stopped limiting anything when it expired, and a policy between two tenant realms
was accepted without effect. Development mode turned on agent features that the configuration switched off.

## What Changes

- **BREAKING** Hearth does not serve an agent while its owner is disabled, suspended or deleted.
- `PATCH /v1/agents/{id}` gives an agent a new owner. The agent routes say why an agent is not served.
- **BREAKING** After a trust policy that names the system realm expires, it permits nothing.
- **BREAKING** A trust policy whose source is a tenant realm is refused.
- Development mode keeps an explicit `false` in `agent_auth.capabilities`.

## Capabilities

### Modified Capabilities
- `agent-identity`: the owner of an agent, and the capability flags in development mode.
- `delegated-authorization`: cross-realm trust policies.

## Impact

`/v1/agents`, every route that serves an agent, the cross-realm check of the admin routes, `serve --dev`.
