## Why

A node kept the passkey challenges that it had handed out in its own memory. When the browser's answer reached another node, or the node had restarted, a correct answer was refused. Any node of a cluster must be able to finish what another node began.

## What Changes

- A challenge carries what the server needs to check the answer (realm, user, purpose, time), encrypted with a key derived from the secret that all nodes share. Handing one out writes nothing.
- The first answer of a registered passkey stores that it was used, in one step with the check that it was not. This holds for all nodes, and for an answer that fails too.
- The page of an application says what to do when the new client secret was not shown: make another one. The secret waits only in the memory of the node that made it, never in the store.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cluster-consistency`: a passkey ceremony can start and end on different nodes.

## Impact

- `src/identity/webauthn.rs`, `src/identity/webauthn/sealed_challenge.rs` (new), `src/identity/engine/passkeys.rs`, `src/identity/keys.rs`.
- `templates/ui/admin/applications/detail.html`.
- Docs: `docs/guides/clustering.md`.
