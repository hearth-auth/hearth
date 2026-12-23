## Why

Hearth could store which SPIFFE ID belongs to which agent, but no route, listener or token grant
ever read a SPIFFE certificate to sign an agent in. The owner decided to remove SPIFFE: an agent
gets the sign-in methods that apps already have.

## What Changes

- **BREAKING** `POST /v1/spiffe-mappings` and `GET`/`DELETE /v1/spiffe-mappings/{agent_id}` are
  removed.
- **BREAKING** The error codes `HEARTH_SPIFFE_*` are removed.

The audit actions `spiffe_id_mapped` and `spiffe_auth_success` stay readable, so that an audit log
or a webhook filter that names them still loads. Nothing writes them any more.

## Capabilities

### Modified Capabilities
- `agent-identity`: the SPIFFE routes leave the list of routes behind `advanced`.

## Impact

Agent API, guides. Mappings already stored are ignored; no migration is needed.
