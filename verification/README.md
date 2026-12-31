# hearth-verification

Model checks of Hearth's protocol designs, written with
[Stateright](https://github.com/stateright/stateright). A model is a Rust
`stateright::Model`. Its tests visit every reachable state of the model, so they find
races that a test of the real code hits only by chance.

The tests run in `make test`, like every other workspace test. To run only them:

```
cargo nextest run -p hearth-verification
```

A model is a small copy of a design, not the code itself. When the code changes a step
that a model copies, change the model in the same PR.

## refresh_family

One grant family on one node. Clients present refresh tokens of the family, and one
revocation runs at the same time: `revoke_session`, `POST /revoke`, or a consent
revocation. With 3 clients and 3 presentations each, the checker visits 1,690,015
states. The test asserts that number, so a change that removes behaviour from the model
also fails.

`Guarantee` lists the properties. `Defence` lists the code that keeps them. Each
`task_*` test turns off the defences that a fixed bug lacked and checks that the model
finds the bug again. The task numbers are those in
`openspec/changes/archive/2026-11-09-production-readiness-remediation/tasks.md`.

| `Defence` | Code, in `src/identity/engine/` |
|-----------|---------------------------------|
| `RotationLocksFamily` | `rotate_grant_family` (`grant_family.rs`) holds the family lock from its read to its write |
| `RotationClaimsPresentedToken` | `commit_refresh_rotation` (`refresh_commit.rs`) claims the presented token in its conditional batch |
| `CommitRechecksSession` | `commit_refresh_rotation` reads the session again before it writes |
| `SessionCascadeLocksFamily` | `revoke_family` (`grant_family_revocation.rs`), called for each family of the session |
| `RevokeEndpointLocksFamily` | `revoke_family`, called by `revoke_presented_token` (`oauth_endpoints.rs`) |
| `RevocationWritesTombstoneAndClaim` | `revoke_family_as_seen` (`grant_family_revocation.rs`) |
| `ConsentRevocationRevokesFamilies` | `end_client_grants` (`oauth.rs`), called by `revoke_consent` (`consent.rs`) |
| `RefreshRequiresConsentRow` | `require_refresh_disclosure` (`consent.rs`), called by `rotate_grant_family` |

## refresh_family_cluster

The same grant family on two nodes that replicate one log. Each client sends each request to
either node. One revocation runs on one of them: `revoke_session`, `POST /revoke`, or a consent
revocation. With one client that presents two tokens and one that presents one, the checker
visits 849,878 states in about 15 seconds. The test asserts that number.

What the model copies from the cluster (the promises are in `docs/dev/CONSISTENCY.md`):

- A write is one entry of the log. Its conditions are decided at its place in the log (W9).
- A read shows the rows that its own node has applied (R5). These can be any distance behind the
  log, but never go back (R3). The model has no time limit for this distance, so it allows more
  than R2 does.
- A request reads again only when its node has applied the entry that answered its last write
  (R1).
- Between two reads of one request, the node can apply more entries.
- Another request can use the session once, which changes the session row (`UseSession`).

The model does not have the family lock and the session row lock. Each process has its own, so
they do not order two nodes. Without them the model allows every order that the code allows, and
more.

`Defence` lists the code that keeps the guarantees. For each one a test turns it off and checks
that the model finds the bug.

| `Defence` | Code, in `src/identity/engine/` unless a path is given |
|-----------|--------------------------------------------------------|
| `ConditionsDecidedInLogOrder` | `RaftCommand::WriteBatchIf` in `src/cluster/state_machine.rs` |
| `WriterAwaitsItsOwnApply` | `await_applied` in `src/cluster/engine/forwarding.rs` |
| `RotationClaimsPresentedToken` | `commit_refresh_rotation` (`refresh_commit.rs`) writes only if the claim is absent |
| `RotationNamesSessionRow` | `commit_refresh_rotation` writes only if the session row is unchanged |
| `LostClaimCountsAsReuse` | `rotate_grant_family` (`grant_family.rs`), on `RotationCommit::AlreadyClaimed` |
| `RevocationNamesFamilyRow` | `revoke_family_as_seen` (`grant_family_revocation.rs`) writes only if the family row is unchanged |
| `RevocationClaimsCurrentToken` | `revoke_family_as_seen` writes the claim of the current token |
| `RevocationWritesTombstone` | `revoke_family_as_seen` writes the tombstone |
| `SessionEndRevokesFamily` | `after_session_revoked` (`sessions.rs`) |
| `ConsentRevocationRevokesFamily` | `revoke_consent` (`consent.rs`) calls `end_client_grants` (`oauth.rs`) |

Every run starts when both nodes have applied the family, its session and its consent row. The
model leaves out expiry and clean-up, writes with an unknown outcome, nodes that stop, snapshots
and changes of the membership.

`refresh_family` is older than the conditional writes: there, a revocation holds the family lock.
`refresh_family_cluster` copies the present code, where a revocation names the row that it read.
