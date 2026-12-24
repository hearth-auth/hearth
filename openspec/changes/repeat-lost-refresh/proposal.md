## Why

A client that refreshes its tokens and does not get the answer, because the connection broke or the node stopped, holds only the old refresh token. When it sent the request again, Hearth took it for a thief and ended the session. So a network fault or the restart of one cluster node signed users out.

## What Changes

- For 10 seconds after a refresh, the same refresh token gets the same successor again, on any node.
- This holds only for the token just before the current one, and only until the successor is used.
- Every other old refresh token still ends the grant and its session.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `oidc-provider`: what happens when a refresh is repeated.

## Impact

Requests that arrive at the same time with one refresh token all succeed and get the same refresh token. Before, one succeeded and the session ended. The stored grant record has one new optional field; an older node ignores it and keeps the old rule. There is no new setting.
