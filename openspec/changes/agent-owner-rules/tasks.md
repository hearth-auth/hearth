## 1. Owner

- [x] 1.1 Live owner check in the shared agent check, for sign-in, exchange, introspection, userinfo, tool calls, approvals, AATs and transaction tokens
- [x] 1.2 Refuse a disabled owner at creation and as new owner
- [x] 1.3 New owner through `PATCH /v1/agents/{id}`, with an audit record
- [x] 1.4 `not_served_reason` in the agent answers; the guide names the limit of local JWT checks

## 2. Policies and flags

- [x] 2.1 An expired policy for the system realm permits nothing
- [x] 2.2 Refuse a tenant realm as source
- [x] 2.3 `serve --dev` keeps an explicit `false`
