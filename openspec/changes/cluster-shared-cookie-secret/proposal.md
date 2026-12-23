## Why

Each process made its own secret for the browser cookies. In a cluster, a browser that signed in on one node was signed out on the next one, and a sign-in at an outside provider failed when the answer reached another node. On one node, a restart signed every browser out. Any node of a cluster must be able to serve any user.

## What Changes

- The first node that starts makes the cookie secret and stores it in the system realm. It is sealed with the storage key when one is set, and a change of that key seals it again. All nodes, and the same node after a restart, use the stored secret.
- The secret can not be configured. The text that said so was wrong.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cluster-consistency`: the cookie secret and the DPoP nonce secret are the same on every node.

## Impact

- `src/identity/engine/token_issue.rs`, `src/identity/engine/construct.rs`, `src/identity/kek_rotation.rs`, `src/cli/serve/router.rs`.
- Docs: `docs/guides/clustering.md`, `docs/guides/configuration-reference.md`.
