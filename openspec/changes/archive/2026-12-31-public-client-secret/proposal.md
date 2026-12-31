## Why

A public client that sent a made-up secret was refused at `/as/par` and `/introspect`, and accepted at
`/token`, `/revoke` and `/device_authorization`. Such a client is configured wrongly, and nothing told
its operator.

## What Changes

- **BREAKING** A public client that presents a non-empty secret gets `401 invalid_client` everywhere.

## Capabilities

### Modified Capabilities
- `client-authentication`: one rule for every endpoint.

## Impact

An app registered as public that sends a `client_secret` must stop sending it, or be registered as a
confidential client.
