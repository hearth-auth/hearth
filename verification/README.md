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

The model takes the family lock for a revocation. The code does not: `revoke_family`
writes only if the family row is still as it read it, and tries again if it is not. Its
write also claims the current refresh token, so a rotation of that token at the same time
is refused.
