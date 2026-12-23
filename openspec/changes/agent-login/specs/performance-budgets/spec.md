## MODIFIED Requirements

### Requirement: Benchmark gates are advisory
Bench gates SHALL report a budget breach as a failed job, and they SHALL NOT block a merge: no benchmark result is a required check. The gates run in the places in the table below.

| Where | What runs | Effect of a breach |
|---|---|---|
| `make bench-gate` | `rbac_check`, `session_lookup`, `storage_gate`, `demotion_latency`, `validate_token` | the make target fails |
| Release workflow, validation job, step 7 | `make bench-gate`, with `continue-on-error: true` | recorded as `FAIL` under "Advisory gates" in `validation-summary.txt`; the release is not blocked |
| `bench-regression.yml`, on pull requests into `main` and pushes to `main` | `storage_gate`, `tiered_storage`, `demotion_latency`, `validate_token` | the job fails; `bench-required-summary` fails; neither is a required check |

`bench-regression.yml` runs only when `src/storage/**`, `src/identity/**`, `benches/**`, `Cargo.toml`, `Cargo.lock`, `scripts/check-bench-regression.sh` or its own setup files change. A change to `src/rbac/**` alone does not run it.

The regression threshold for every operation is +20%. No gate enforces it. At release, the release engineer reviews a regression of more than 20% against the recorded baseline. On a pull request, `scripts/check-bench-regression.sh` compares each bench's mean with the cached `main` baseline and emits a warning when a mean grows by more than 10%. It always exits 0.

The `token_validation`, `user_lookup`, `oidc_exchange`, `oauth`, `admin` and `audit` benches assert no threshold. The `point_lookup` bench asserts a threshold, but no workflow and no make target runs it. The only load test in CI, `loadtest-smoke`, treats latency as advisory.

#### Scenario: A gate breaches on a pull request
- **WHEN** a pull request changes `src/identity/**` and the `validate_token` gate measures p99 above its limit
- **THEN** the `bench-regression` job fails
- **AND** the pull request can still merge, because the job is not a required check

#### Scenario: A gate breaches at release
- **WHEN** `make bench-gate` fails during release validation
- **THEN** `validation-summary.txt` records the benchmark gate as `FAIL`
- **AND** the release is not blocked by it

#### Scenario: A mean regresses by more than 10%
- **WHEN** a bench's mean on a pull request is more than 10% above the cached `main` baseline
- **THEN** the workflow emits a warning annotation
- **AND** the regression check exits 0

## REMOVED Requirements

### Requirement: Agent API key verification budget
**Reason**: Agent API keys are removed.
**Migration**: None.
