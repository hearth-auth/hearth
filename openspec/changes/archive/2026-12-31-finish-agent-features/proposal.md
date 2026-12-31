## Why

Three parts of the agent features needed an administrator where the agent should act itself, or did
not work outside Hearth's own API: the approval flow refused a token for a registered resource and the
token of a third-party application, AATs and transaction tokens needed an administrator's token, and an
operator of the server could remove the trust policy that limits operators. The console could not
manage agents, and nobody was told that an agent waits for an approval.

## What Changes

- An approval request, its answer and the approved call work with a token for a registered resource,
  and for a third-party application that acts for a user.
- Hearth sends the user a mail when a request waits, and the account page shows how many wait.
- An agent issues, derives, validates and revokes AATs, and issues and consumes transaction tokens, with
  its own login. Such a token ends with the token it was made from.
- **BREAKING** The console obeys the trust policy of a realm. Once a realm has a policy, a server
  operator can change its policies only with a token made on the server.
- `agent_auth.requests_per_minute` sets the request limit of an agent. The default stays 1,000.
- `dpop_bound_access_tokens` makes one agent prove its key. It is off by default.
- The console manages agents. Pages of a capability that is off answer `404`.
- **BREAKING** `agents` is a reserved realm name.
- A revoke on the delegations page lasts until the user signs in to the application again.
- The audit log records refused tool calls too, and a token exchange names the client that did it.

## Capabilities

### Modified Capabilities
- `agent-approvals`: who can ask, and the mail to the user.
- `agent-identity`: the request limit is a setting, an agent can be made to prove its key, and what the audit log records.
- `delegated-authorization`: agents use AATs and transaction tokens themselves; trust policies; the delegations page.
- `ui-routing`: pages for agents, and pages of a capability that is off.

## Impact

Approval requests that wait during the upgrade stay valid. The first cleanup adds them to the index of
their user. A realm named `agents` must get another name before the upgrade.
