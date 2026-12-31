## Why

The second factor is locked for five minutes after five wrong codes. Two counts decided this: one per node, and one that all nodes shared but that started again every five minutes by the clock. In a cluster, wrong codes sent to several nodes around such a moment were not all counted together. The time until the lock ends also differed from node to node.

## What Changes

- One count per user, stored for all nodes, replaces both. A guess is counted before the code is checked, in one step with the check that the second factor is not locked.
- The lock lasts five minutes from the last guess, on every node and after a restart.
- The other limits stay per node. The guides say so with numbers.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `mfa-policy`: the lock after wrong codes.
- `cluster-consistency`: the count of wrong second-factor codes is no longer per node.

## Impact

- `src/identity/engine/mfa_single_use.rs`, `src/identity/engine/mfa.rs`, `src/identity/engine/rate_limit.rs`, `src/identity/engine/store.rs`, `src/identity/keys.rs`.
- Docs: `docs/dev/CONSISTENCY.md`, `docs/guides/clustering.md`, `docs/guides/security-hardening.md`.
