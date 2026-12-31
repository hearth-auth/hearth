# Hearth Testing Architecture

## Why This Exists

Auth systems have uniquely high stakes. A subtle bug in session handling or token validation is a security vulnerability, not just a feature regression. Hearth's testing infrastructure is established as part of initial project scaffolding (Phase 0) so that every line of production code is written test-first from day one.

This document is the canonical reference for Hearth's testing strategy. It defines eight testing layers, the tooling that supports them, and the phased rollout that grows test coverage alongside the codebase.

---

## Testing Layers

### 1. Unit Tests (Inline, TDD)

Unit tests live alongside production code in `#[cfg(test)]` modules. They test internal invariants, algorithms, and data structures. They are written *before* the implementation following red-green-refactor.

**Scope**: Storage engine internals (WAL append, memtable operations, compaction logic), crypto helpers (key derivation, constant-time comparisons), data serialization (identity records, RBAC role/group/assignment records), RBAC resolution (group BFS, role composition DAG, cycle detection, cap enforcement).

**Example locations**:
```
src/storage/wal.rs         → #[cfg(test)] mod tests;  (body in src/storage/wal/tests.rs)
src/identity/credential.rs → #[cfg(test)] mod tests { ... }
src/rbac/resolve.rs        → #[cfg(test)] mod tests;  (body in src/rbac/resolve/tests.rs)
```

**Convention**: Every public function in an internal module has at least one unit test. Every bug fix adds a regression test before the fix.

**No doctests.** Hearth deliberately does not use Rust doctests (runnable `///` example blocks). Every test goes in a `#[cfg(test)] mod tests` block or under `tests/`. Reasons: doctests compile as separate crates (slow), can't share the `hearth-test-support` harness, require a second runner (`cargo test --doc`) because `cargo nextest` doesn't execute them, and offer no coverage that a regular test can't. Runnable documentation examples belong in [`examples/`](../../examples/); non-runnable illustrative snippets inside doc comments MUST be fenced as `\`\`\`text`, `\`\`\`json`, or similar — never a bare `\`\`\`` or `\`\`\`rust`, either of which rustdoc treats as an executable doctest.

### 2. Integration / Black Box Tests (`tests/` Directory)

Black box tests interact with Hearth exclusively through its public API surface. They never import from internal modules — if a refactor breaks these tests, the public contract changed.

The harness has two modes:

- **In-process**: the test builds the engines inside the test process and calls the library's public API directly. This is a test tool, not a deployment mode: Hearth ships only as a server (there is no embedded/library mode).
- **Server**: the test starts a Hearth server on a random port and sends HTTP requests to the OIDC, SCIM and admin endpoints.

The same test logic can run against both modes through shared async test functions.

**Scope**: Auth flows end-to-end (OAuth2 authorization code, client credentials, device flow), session lifecycle (create, validate, refresh, revoke, expire), authorization (role assignment, token claim population, `hasPermission` semantics, realm/org scoping), user CRUD (create, read, update, delete, list, search), token issuance and validation (JWT signing, verification, claims, expiration).

**Key constraint**: Zero imports from `hearth::internal::*` or any non-public module. Tests use only the public API defined in `src/lib.rs`.

### 3. Property-Based Tests (`proptest`)

Property tests generate random inputs and assert that invariants hold universally, catching edge cases that hand-written tests miss.

**Scope**:
- **Storage engine**: Random sequences of writes, reads, and deletes maintain data integrity. WAL replay after any prefix of operations produces a consistent state.
- **Authorization**: Random role DAGs and group-membership graphs (cycle-free) produce correct resolved permission sets. Cycle detection rejects arbitrary cyclic topologies.
- **Credential handling**: Arbitrary byte inputs to parsing functions never panic. Round-trip serialization is identity: `deserialize(serialize(x)) == x`.

**Configuration**: Property tests default to 256 cases in development and 10,000+ cases in CI extended runs. Regressions are persisted in `proptest-regressions/` files alongside the test source.

### 4. Fuzz Testing (`cargo-fuzz` / `libFuzzer`)

Coverage-guided mutation testing for all parsing and input-handling code paths. Fuzz targets run under `libFuzzer` and integrate with OSS-Fuzz for continuous fuzzing.

**Scope**:
- Token parsing (JWT header, payload, signature)
- OIDC request parsing (authorization requests, token requests, discovery documents)
- SAML XML parsing (when SAML is implemented in Phase 2)
- Configuration file parsing (TOML/YAML server config)
- Wire protocol deserialization (client-server protocol messages)

**Structure**:
```
fuzz/
├── Cargo.toml
└── fuzz_targets/
    ├── token_parse.rs
    ├── oidc_request.rs
    ├── config_parse.rs
    └── wire_protocol.rs
```

Each fuzz target is a standalone binary that accepts arbitrary bytes and exercises a single parsing entry point.

### 5. Crash-Recovery Simulation Testing (`hearth-simulation`)

Hearth's `simulation/` crate exercises crash recovery and concurrent-I/O behavior against
oracle-checked invariants, inspired by FoundationDB's approach to proving correctness under
failure — but **without** a deterministic scheduler.

**How it works**:
- Tests run on **real OS threads** (`std::thread`) against **real temporary directories** (`tempfile`)
- Production code stays unchanged; faults are injected through `FaultFs`, an implementation of Hearth's `Fs` trait
- **Fault injection**: disk I/O failures and per-op latency jitter (`FaultFs::latency_seed`, a splitmix64 perturbation)
- Crashes are simulated by dropping/aborting an engine mid-operation and reopening from the on-disk WAL + SSTs
- **Power loss** (`FaultFs::with_power_loss`): the simulated disk keeps only what was synced. File contents count from `sync_all`/`sync_data`, and new, renamed or removed names count from `sync_dir`. `tests/power_loss.rs` cuts the power at every change to the disk of a workload with flushes and compactions, and checks every acknowledged write after the restart

> **No deterministic replay.** Concurrency interleavings are nondeterministic across runs.
> Where a test declares a fixed `seed` constant, that value is a **static diagnostic label**
> surfaced in assertion messages — it does not drive scheduling or reproducible replay.
> A failing run is not guaranteed to reproduce from its reported seed. See `simulation/src/lib.rs`.
> This crate does not simulate a network. Partitions, `kill -9` of cluster nodes and peer-link
> delays are the Jepsen layer's job (below). Clock skew is not tested: Docker containers share
> one kernel clock.

#### Cluster fault testing (Jepsen)

`jepsen/` runs real Jepsen against five hearth nodes in Docker, built from the shipped image
without `dev-endpoints`. Workloads drive the admin API and the OAuth endpoints while faults hit
the cluster; checkers (Knossos, set, and Hearth-specific ones, each proven first on a planted
violation) read the history. Each test expects **pass**, or **xfail** for a promise that an open
item (G1–G9) in [CONSISTENCY.md](./CONSISTENCY.md) breaks today; the test list is in §9 there.

```bash
make jepsen                   # every test, 300 s of faults each
make jepsen TEST=staleness    # one test
docker compose -f jepsen/docker/compose.yaml exec -T control \
  bash -c 'cd /jepsen && lein test'   # the harness's own unit tests (after make jepsen-up)
```

How to read a run: [`jepsen/README.md`](../../jepsen/README.md).

**We provide the domain-specific test oracles** — assertions about what must be true regardless of the failure scenario:
- "After crash recovery, no committed session is lost"
- "Permission graph remains acyclic after any operation sequence"
- "WAL replay produces identical state to the original write sequence"
- "Hot/cold tier transitions preserve all data"

**Phasing**: Simulation testing grows incrementally:
- **Phase 0**: Storage engine fault injection — simulated disk failures during WAL writes, crashes mid-flush, recovery verification
- **Phase 2+**: Network partitions, `kill -9` and peer-link delays on a real cluster — the Jepsen layer above (`make jepsen`). Promises and expected results: [CONSISTENCY.md](./CONSISTENCY.md) §9

**Structure**:
```
simulation/
├── Cargo.toml            # Depends on hearth as lib (features = ["test-hooks"])
└── src/
    ├── lib.rs            # FaultFs + oracle traits
    └── tests/
        ├── power_loss.rs # Power loss at every change to the disk
        ├── wal_crash.rs  # WAL crash-recovery scenarios
        └── ...
```

### 6. Adversarial / Security Tests

A dedicated test module that actively tries to break security properties. These tests are written from an attacker's perspective.

**Scope**:

| Category | What We Test |
|----------|-------------|
| Timing attacks | Constant-time password comparison (statistical timing analysis) |
| Token forgery | Modified JWTs, expired tokens, wrong signing keys, alg=none, key confusion |
| Privilege escalation | Reserved-namespace abuse, role-composition cycles, group-membership cycles, cap-bypass attempts, oversized JWT claims |
| Replay attacks | Reused authorization codes, replayed session tokens, nonce reuse |
| Input injection | Null bytes in usernames, unicode normalization attacks, oversized inputs, header injection |
| Credential stuffing | Rate limiting under sustained credential guessing attempts |

These tests live in `tests/adversarial.rs` and are part of the standard CI test suite (not gated behind extended runs).

### 7. Conformance Tests

Verify standards compliance against Hearth's protocol endpoints.

**What exists today (verified 2026-09-21).** In-repo, hand-written conformance suites — not
the certifying bodies' own harnesses:

| Suite | File |
|---|---|
| OIDC Core / Discovery | `tests/oidc_conformance.rs` |
| PAR (RFC 9126) | `tests/par.rs`, `tests/par_client_auth.rs` |
| JAR (RFC 9101) | `tests/jar.rs` |
| DPoP (RFC 9449), incl. `dpop_bound_access_tokens` | `tests/dpop.rs`, `tests/dpop_refresh_binding.rs` |
| RFC 8693 token exchange | `tests/rfc8693_conformance.rs` |
| RFC 8707 resource indicators | `tests/rfc8707_conformance.rs` |
| RFC 9728 Protected Resource Metadata | `tests/rfc9728_conformance.rs` |
| Federation (OIDC RP side) | `tests/federation_conformance.rs` |
| SDK contract vs `openspec/specs/sdk-support-contract/spec.md` | `scripts/check-sdk-conformance.sh` (CI job `sdk-conformance`) |

These run in the ordinary `nextest` workspace suite and are therefore required-pass on merge.

#### External suites — what has been run (2026-11-08)

`make conformance-oidf` (`scripts/conformance-oidf.sh`) runs the OpenID Foundation conformance
suite (`gitlab.com/openid/conformance-suite`, pinned tag `release-v5.3.4`) in Docker against a
production-mode Hearth: `serve -c`, TLS on, a real KEK, never `--dev`. `PLAN=config|basic|dynamic`
runs one plan. The script exits non-zero on a failed condition, on a warning or a skipped module
with no recorded decision (`scripts/conformance-oidf/expected-warnings.json`,
`expected-skips.json`), and when a plan does not export. `make conformance-oidf-check` runs the
script's own guards and self-tests (`scripts/tests/conformance-oidf.test.sh`). Full write-up:
[`reports/oidf-conformance-2026-11-08.md`](../../reports/oidf-conformance-2026-11-08.md).

| Suite | Status |
|---|---|
| **OIDF Config OP** (`oidcc-config-certification-test-plan`) | **Passes** (2026-11-08): 39 conditions passed, 0 failed, 1 warning (`resource_indicators_supported`, a field that Hearth no longer sends). The RS256 failure of 2026-09-21 is gone. A release step (`docs/release-runbook.md`). |
| **OIDF Basic OP** (`oidcc-basic-certification-test-plan`) | **Passes** (2026-11-14): 1744 conditions passed, 0 failed, 10 warnings; each warning and skip has a recorded decision (`reports/oidf-conformance-2026-11-14.md`). The two static clients of the conformance config set `require_pkce: false` (#780). |
| **OIDF Dynamic OP** | **Fails, and that is not a goal** (owner decision #784). Most failures are design choices: code flow only, no `jwks_uri`, no signed UserInfo, no `request_uri` by reference, no RS256 client assertions. The report lists the known failures; a failure that is not on that list is a regression. |
| OIDF Implicit / Hybrid OP | **Not run.** Hearth supports the code flow only. |
| SCIM compliance suite | **Not run — and none exists to run.** The IETF operates no SCIM certification programme. The available options are Microsoft's hosted Entra SCIM Validator (needs a publicly reachable endpoint) and third-party checkers such as `scim2-tester`; neither is a certifying body's harness. |
| SAML interop suite | **Not run.** The OASIS interop programme is dormant; the practical options are hosted services requiring public ingress. |

> **Hearth is NOT certified, and MUST NOT be represented as certified, "OpenID Certified",
> conformant, or as "passing the OpenID conformance suite".** Only the Config OP plan passes, and
> a local run is not certification: that requires an OpenID Foundation certification agreement,
> a submitted passing test log, and OIDF acceptance. None of that has happened. The same applies
> to SCIM and SAML, for which nothing external has been run at all.

### 8. Benchmarks (`criterion`)

Performance regression detection with statistical rigor. Benchmarks live in `benches/` and run
with `criterion`.

The latency and throughput budgets, the measurement conditions, and the gate that enforces each
budget (bench assertion, `make bench-gate`, `bench-regression.yml`, the load-test budget) are
normative and live in [`openspec/specs/performance-budgets/spec.md`](../../openspec/specs/performance-budgets/spec.md).
Change a budget only through an OpenSpec change. Published figures live in
[`docs/perf/`](../perf/).

---

## Rust Tooling

| Purpose | Tool/Crate | Notes |
|---------|-----------|-------|
| Test runner | `cargo-nextest` | Parallel execution, better output, test retries |
| Watch mode | `bacon` | TDD red-green-refactor loop, faster than cargo-watch |
| Property testing | `proptest` | Mature shrinking, regression persistence |
| Fuzz testing | `cargo-fuzz` (libFuzzer) | Coverage-guided, OSS-Fuzz integration |
| Undefined behaviour in `unsafe` | Miri (`make miri`) | Runs each `unsafe` file's unit tests from `unsafe-check/` (Hearth's C dependencies are beyond Miri): Tree Borrows, data-race detection, several scheduler seeds, on the nightly `unsafe-check/rust-toolchain.toml` pins |
| Memory errors | AddressSanitizer (`make asan`), glibc heap checking (`make heap-check`) | ASan over the same `unsafe-check/` tests at full stress size; heap checking (`libc_malloc_debug.so` + `MALLOC_CHECK_=3` + `MALLOC_PERTURB_=165`, via `scripts/heap-check-runner.sh`) over Hearth's tests of the cells built on `EpochCell` |
| Leaks | LeakSanitizer (`make leak-check`) | The whole suite, built with `-Zsanitizer=leak` on the same pinned nightly. Each test process, and the server binary that `tests/graceful_shutdown.rs` stops with SIGTERM, fails (exit 23) if it leaves a heap block that no pointer reaches: a reference cycle, a forgotten value, a node a data structure lost. To keep a temp dir, call `TempDir::keep`, not `mem::forget`: LSan reports the forgotten path. A test that builds a cluster node calls `cluster_threads::end_before_this_test()` first: the node's threads end in the background, and LSan reports what they still hold when the process exits. Leaves out the tests that measure glibc's allocator |
| Bounded proofs of the storage formats | Kani (`make kani`) | Harnesses in `src/storage/**/proofs.rs`, compiled only under `cfg(kani)`. For every input up to each harness's bound, the WAL entry codec and the SST entry, data-block, index-entry, block-handle, footer-key and filter codecs round-trip, and their decoders (and the v3 footer parser) return `Ok` or `Err`: no panic, overflow or out-of-bounds slice. The WAL batch payload decoder and the v4 footer and v2 parsers have no proof: CBMC runs out of memory on them at every bound tried. Property tests in `src/storage/wal/tests.rs` cover the batch payload codec instead. `-Z stubbing` replaces `fmt::format`; harnesses `mem::forget` a `StorageError` instead of dropping it (`src/storage/kani_support.rs`), and round-trips loop over each concrete length, because CBMC does not finish on `io::Error`'s drop or on symbolic-length copies |
| Benchmarks | `criterion` | Statistical benchmarking, regression detection |
| HTTP testing | `reqwest` (test dependency) | For black box server-mode tests |
| Outside login providers | `tests/simulators/check.py HEARTH MOCK_IDP` | Nightly: SAML sign-ins, forged answers and SCIM pushes as nine providers do them, played by the simulator `mock-idp`. A pass means "tested against a simulator", not "tested with Okta" |
| Test fixtures | Custom `TestHarness` | Starts an in-process or server instance, handles cleanup |
| Coverage | `cargo-llvm-cov` | LLVM-based, accurate line/branch coverage |
| Simulation | `hearth-simulation` crate (`FaultFs`) | Real-thread crash recovery, I/O fault + latency injection |
| Snapshot testing | `insta` | Serialization format stability, error message stability |
| Mocking | Minimal / avoid | Prefer real implementations; trait-based DI only where essential (clock, filesystem) |

### Why Minimal Mocking

Hearth avoids mocks in favor of real implementations. Mocks test that your code calls the right functions with the right arguments — they don't test that the behavior is correct. For an auth system where correctness is a security property, this distinction matters.

The only places where trait-based dependency injection is used are true environmental boundaries:
- **Clock**: Injected for deterministic time in tests (token expiration, session timeout)
- **Filesystem**: Injected for simulation testing (fault injection on disk I/O)
- **Randomness**: Injected for deterministic token generation in tests

Everything else uses real implementations, including the storage engine, the permission graph, and the crypto stack.

A repo-wide audit confirmed this approach at scale: all `#[cfg(test)]` blocks in `src/` are standard unit-test modules — no production code paths are gated by a test flag (category D clean). The improvable findings that *were* uncovered (assertion quality, setup discards, stale ignores) belong to different anti-pattern categories; mocking over-reach was not a problem because this policy is enforced from day one. See the [Test Quality Anti-Patterns](#test-quality-anti-patterns) section below.

---

## Black Box Test Infrastructure

### TestHarness

```rust
// test-support/src/common.rs

/// TestHarness wraps a running Hearth instance (in-process or server mode)
/// and provides only public API access.
pub struct TestHarness {
    mode: HarnessMode,
}

enum HarnessMode {
    /// The engines run in the test process; calls go through the public API
    InProcess {
        // Public Hearth client handle
        // Temp directory for data
    },
    /// HTTP client pointed at a running Hearth server
    Server {
        // Base URL (http://127.0.0.1:{random_port})
        // HTTP client (reqwest::Client)
        // Child process handle
        // Temp directory for data
    },
}

impl TestHarness {
    /// Start in-process engines with an isolated temp directory.
    pub async fn in_process() -> Self { /* ... */ }

    /// Start a Hearth server process on a random port.
    /// Returns Err if the server binary is not built.
    pub async fn server() -> Self { /* ... */ }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        // Stop server process (if server mode)
        // Remove temp data directory
    }
}
```

### Dual-Mode Test Pattern

The same test logic runs against both in-process and server modes:

```rust
// tests/sessions.rs

use hearth_test_support::common;
use common::TestHarness;

async fn run_session_lifecycle_test(h: &TestHarness) {
    // Create a user
    // Authenticate, obtain a session
    // Validate the session
    // Refresh the session
    // Revoke the session
    // Confirm validation now fails
}

#[tokio::test]
async fn session_lifecycle_in_process() {
    let h = TestHarness::in_process().await;
    run_session_lifecycle_test(&h).await;
}

#[tokio::test]
async fn session_lifecycle_server() {
    let h = TestHarness::server().await;
    run_session_lifecycle_test(&h).await;
}
```

Server-mode tests are `#[ignore]`-tagged until the HTTP layer exists, but the harness and test structure are ready from day one.

---

## Project Structure

```
hearth/
├── Cargo.toml
├── src/
│   ├── lib.rs                  # Public library API (used by the in-process harness)
│   ├── main.rs                 # Binary entry point
│   ├── cli/                    # The binary's commands (serve, backup, config, ...)
│   ├── storage/
│   │   ├── mod.rs
│   │   ├── wal.rs              # + inline #[cfg(test)] unit tests
│   │   └── ...
│   ├── identity/
│   ├── rbac/
│   └── protocol/
├── tests/                      # Black box integration tests
│   ├── common/
│   │   └── mod.rs              # TestHarness
│   ├── auth_flows.rs           # OIDC/OAuth end-to-end
│   ├── sessions.rs             # Session lifecycle
│   ├── permissions.rs          # Authorization checks
│   ├── users.rs                # User CRUD
│   └── adversarial.rs          # Security-focused tests
├── fuzz/                       # cargo-fuzz targets
│   ├── Cargo.toml
│   └── fuzz_targets/
│       ├── token_parse.rs
│       └── ...
├── benches/                    # Criterion benchmarks
│   ├── token_validation.rs
│   ├── session_lookup.rs
│   ├── permission_check.rs
│   ├── user_lookup.rs
│   └── token_issuance.rs
└── simulation/                 # real-thread crash-recovery simulation tests
    ├── Cargo.toml              # Depends on hearth as lib (features = ["test-hooks"])
    └── src/
        ├── lib.rs              # FaultFs + oracle traits
        └── tests/
            ├── wal_crash.rs    # WAL crash-recovery scenarios
            └── ...
```

---

## TDD Workflow

The development loop for every feature:

1. **Write a failing test** that describes the desired behavior
2. **Run `bacon test`** (continuous watch) — see it fail (red)
3. **Write the minimal implementation** to make it pass (green)
4. **Refactor** while keeping tests green
5. **Add a black box test** for the same behavior through the public API (if applicable)

### Nextest Configuration

```toml
# .config/nextest.toml

[profile.default]
retries = 0
slow-timeout = { period = "30s", terminate-after = 2 }
fail-fast = true

[profile.ci]
retries = 2
fail-fast = false
```

Tests reach no outside service: the setup script `scripts/tests-without-network.sh` gives every
test, and every server that a test starts, a proxy address where nobody answers. Servers on
`localhost` stay reachable. A test that needs the answer of a service brings its own stand-in.

### Bacon Configuration

```toml
# bacon.toml

[jobs.test]
command = ["cargo", "nextest", "run"]
watch = ["src", "tests"]

[jobs.test-unit]
command = ["cargo", "nextest", "run", "--lib"]
watch = ["src"]
```

---

## CI/CD Test Tiers

| Tier | Trigger | Tests | Time Budget |
|------|---------|-------|-------------|
| **Fast** | Every commit / PR | Unit + black box integration | < 5 min |
| **Standard** | PR merge to main | + benchmarks (advisory) | < 15 min |
| **Extended** | Nightly | + property tests (high iteration count), fuzz (time-boxed) | < 60 min |
| **Full** | Weekly / pre-release | + simulation, extended fuzz, conformance suites | < 4 hrs |

### Tier Details

**Fast** (every commit): Runs `cargo nextest run` with the default profile. This covers all `#[cfg(test)]` unit tests and all non-ignored integration tests. Developers should be able to run this locally in under 5 minutes.

On a pull request, CI runs the whole suite once: in the `leak-check` job, under LeakSanitizer on the pinned nightly. The `quality` job then runs only the tests that LeakSanitizer leaves out (`make test-lsan-excluded`) and `make heap-check`, on stable. The `lint` job type-checks every target on stable. On `main`, `quality` also runs the whole suite on stable (`make test`), and the `coverage` workflow measures coverage. A test that fails only on stable therefore shows on `main`, after the merge.

`unsafe` code (ARCHITECTURE.md §9.2) is checked in this tier too. CI's `unsafe-code` job runs `make miri` and `make asan` over `unsafe-check/`, and `quality` runs `make heap-check`. `make unsafe-check` runs all three locally. CI's `leak-check` job runs `make leak-check`, the whole suite under LeakSanitizer (#445). With the crossbeam-skiplist `range` walk of #445 put back in the memtable, it fails; its first run found the reference cycle between the RBAC and identity engines (#523). Each was seen red against a seeded bug — `EpochCell` with its grace period removed — before it was trusted: Miri reports data races between a read and the deallocation, ASan heap-use-after-free, and under heap checking the hot-tier, block-cache, shard-map and flush-race tests crash with SIGSEGV in every pass. `tests/unsafe_check_harness.rs` fails if a file in `src/` gains `unsafe` that `unsafe-check/` does not compile.

CI's `kani` job runs `make kani` on pull requests that touch `src/storage/**` or `src/core/**`, and on every push to `main`.

**Standard** (merge to main): Adds benchmarks. The `Benchmark Regression Gate` workflow
runs when a change touches the storage engine, identity or the benchmarks. Its result is
advisory: it is not a required check. The RBAC limits (`resolve_permissions` p99 > 1 ms,
`hasPermission` p99 > 1 us) are in `make bench-gate`, which runs before a release and on
your machine, not on a pull request.

**Extended** (nightly): Runs `proptest` with a high case count (10,000+), `cargo fuzz` time-boxed to 30 minutes per target, and simulation tests with a broad seed range. Failures file issues automatically.

**Full** (weekly): Everything in Extended plus longer fuzz runs (4 hours per target), simulation tests with exhaustive seed exploration, and conformance test suites. This is the "prove it's correct" tier.

---

## Coverage Policy

Coverage is measured with `cargo-llvm-cov` and tracked in CI.

**Targets** (aspirational, not gating):
- Storage engine: > 90% line coverage
- Auth/identity logic: > 85% line coverage
- Protocol handling: > 80% line coverage
- Overall: > 80% line coverage

Coverage is a useful signal, not a goal in itself. 100% coverage of trivial code is less valuable than 70% coverage of carefully-chosen properties. The property tests and simulation tests provide confidence that raw coverage numbers cannot.

Coverage reports are generated on every merge to main and published as CI artifacts.

---

## Test Quality Anti-Patterns

The following anti-patterns produce tests that compile and pass without actually verifying the behavior they claim to test — a phenomenon called *false confidence*. Each entry states a MUST NOT rule, shows a concrete counter-example, and gives the recommended alternative. The taxonomy was defined in the [HEA-565 audit plan](/HEA/issues/HEA-565#document-plan).

> **CI enforcement**: `scripts/check-test-quality.sh` (wired into `make check`, `make ci-fast`, and the GitHub Actions `check` job) fails the build on new occurrences of the most mechanical anti-patterns. See the [CI enforcement](#ci-enforcement-scriptscheck-test-qualitysh) subsection at the bottom of this section for the exact rules; they take no per-line exception.

---

### A — Assertions That Don't Actually Assert Behavior

**MUST NOT** use `assert!(x.is_ok())` or `assert!(x.is_err())` without checking the value or error variant. A call returning `Ok(wrong_value)` or the wrong `Err` variant still passes.

```rust
// Wrong: passes even if the error is a configuration error, not a validation error
assert!(engine.create_user(req).await.is_err());

// Right: pin the specific failure mode
assert!(matches!(
    engine.create_user(req).await,
    Err(IdentityError::DuplicateEmail)
));
```

**MUST NOT** use `.unwrap()` or `.expect()` as the sole verification in a test body. The returned value MUST be inspected with a follow-up `assert*!` macro.

**MUST NOT** write `#[test]` functions with zero `assert*!` macro calls. A test body that never asserts anything is not a test.

---

### B — Test Scaffolding That Hides Real Failures

**MUST NOT** silently discard errors during the test arrange phase with `.ok()` or `let _ = …` unless the discard is documented as intentional teardown.

```rust
// Wrong: silently continues if user creation failed; all subsequent assertions are vacuous
let _ = harness.identity().create_user(req).await;

// Right: fail loudly if setup fails
let user = harness.identity().create_user(req).await
    .expect("test setup: user must exist before testing session flow");
```

**MUST NOT** use `unwrap_or_default()` or `or_default()` in test assertions. A missing value silently becomes the type default, and the assertion passes vacuously even when the real call failed.

---

### C — Behavior Drift from the Test's Claimed Purpose

**MUST NOT** name or document a test as verifying behavior X when its assertions verify behavior Y.

```rust
// Wrong: name says "rejects" but the body asserts Ok
#[tokio::test]
async fn create_user_rejects_duplicate_email() {
    assert!(engine.create_user(dup_req).await.is_ok()); // contradicts the name
}
```

**MUST NOT** re-implement the function under test inside the arrange phase and compare outputs against the result — this is circular validation and can never fail in a meaningful way.

---

### D — Mocking and Dependency Replacement

**MUST NOT** write hand-rolled in-test trait implementations for storage, permission, or identity engines that diverge from production behavior. See [Why Minimal Mocking](#why-minimal-mocking).

**MUST NOT** gate production code paths behind `#[cfg(test)]`. Production behavior MUST be identical regardless of the test compilation flag.

```rust
// Wrong: security check is silenced when compiling tests
fn validate_token(&self, t: &str) -> Result<Claims> {
    #[cfg(test)]
    return Ok(Claims::default()); // bypasses signature verification
    // ...real validation...
}
```

**MUST NOT** add `pub(crate)` accessors solely to expose invariant-protected internal state to tests.

---

### E — Time, Ordering, and Determinism

**MUST NOT** use `std::thread::sleep` or `tokio::time::sleep` with a fixed duration to wait for asynchronous state changes. Use `tokio::time::pause()` + `advance()`, or the injected `MockClock`, for deterministic time control. A wait for a condition that real threads or processes bring about goes through `test-support/src/poll.rs` (see [CI enforcement](#ci-enforcement-scriptscheck-test-qualitysh)).

```rust
// Wrong: flaky under load; the sleep may not be long enough
tokio::time::sleep(Duration::from_millis(100)).await;
assert!(session.is_expired());

// Right: advance the injected clock exactly as far as needed
clock.advance(Duration::from_secs(3601));
assert!(session.is_expired(&clock));
```

**MUST NOT** assert on the iteration order of `HashMap` or `HashSet` without sorting the output first — iteration order is not guaranteed.

Clippy refuses `SystemTime::now()` and `OffsetDateTime::now_utc()` everywhere (`clippy.toml`). Tests read the injected `FakeClock`, or `SystemClock` when the real time is the point.

---

### F — Coverage of Negative Paths

**MUST NOT** assert only that a security-relevant call returned an error without specifying which error variant was returned. Every adversarial test MUST pin the rejection reason.

```rust
// Wrong: passes even if rejection is a server error rather than an auth check
assert!(result.is_err(), "tampered token must be rejected");

// Right
assert!(
    matches!(result, Err(IdentityError::InvalidToken)),
    "tampered token must be rejected with InvalidToken"
);
```

---

### G — Property Tests That Don't Exercise the Interesting Region

**MUST NOT** write `proptest` strategies that exclude the values most likely to trigger failures (e.g., empty strings, `0`, boundary integers). Overly narrow strategies produce high pass rates with low confidence.

**MUST NOT** write tautological property assertions. `assert_eq!(round_trip(x), x)` only has value if the strategy generates inputs that exercise real serialization edge cases (negatives, empty, max-length, non-ASCII).

**SHOULD** run at least 256 cases in development and 10,000+ cases in the CI extended tier.

---

### H — Simulation, Fuzz, Conformance, and Benchmarks

**MUST NOT** write simulation tests that inject faults *after* the write-under-test completes — fault injection MUST happen mid-operation to exercise crash-recovery semantics.

**MUST NOT** write fuzz targets that consume bytes without ever triggering a failure on malformed input. Confirm the harness rejects known-bad inputs before merging.

**MUST NOT** mark benchmarks `#[ignore]` without a tracking issue ID in the annotation. Benchmarks with no CI execution path are dead code and MUST be either scheduled or deleted.

---

### I — Stale `#[ignore]` Markers

**MUST NOT** leave `#[ignore = "…"]` with a reason that is no longer accurate. Stale ignore annotations hide real coverage gaps.

```rust
// Wrong: HTTP layer has existed since Phase 1; reason is stale
#[ignore = "HTTP layer not yet implemented"]
async fn server_mode_crud() { ... }

// Right: state the actual blocker with a tracking reference
#[ignore = "TestHarness::server() not yet wired — tracked in HEA-XXX"]
async fn server_mode_crud() { ... }
```

`#[ignore]` markers MUST be reviewed at each phase boundary. When the blocking condition resolves, the annotation MUST be removed or updated.

---

### K — Empty-Collection Round-Trip Fixture

**MUST NOT** construct a struct fixture with semantically significant authorization fields (`roles`, `groups`, `org_groups`) initialized to empty collections when that struct participates in a round-trip or backup/restore test. An empty-collection fixture makes every round-trip assertion on those fields vacuous: `vec![] == vec![]` holds whether the implementation preserves the field, truncates it, or discards it entirely.

This is the same family as the existing vacuous-`is_ok()` rule (category A). The generalisation: *an assertion whose fixture cannot distinguish pass from fail is not a test.*

```rust
// Wrong: TokenClaims with empty roles/groups/org_groups in a backup round-trip test.
// If the importer drops all authz state, verified_claims.roles is still [] — the test
// cannot distinguish a working importer from one that silently destroys authz state.
let claims = TokenClaims {
    roles: Vec::new(),       // ← vacuous fixture
    groups: Vec::new(),      // ← vacuous fixture
    org_groups: Vec::new(),  // ← vacuous fixture
    ..
};
// … export, restore … //
assert_eq!(verified_claims.roles, vec![]); // passes even if importer dropped all roles

// Right: populate each authz field so the round-trip assertion can actually fail.
let claims = TokenClaims {
    roles: vec!["docs.publisher".to_string()],
    groups: vec!["editors".to_string()],
    org_groups: vec!["acme/editors".to_string()],
    ..
};
// … export, restore … //
assert_eq!(verified_claims.roles, vec!["docs.publisher".to_string()],
           "roles must survive backup/restore");
```

There is no exception. A test that does not exercise authz state, such as a signing-key continuity test that checks the JWT signature only, still populates the fields: a value costs it nothing, and the fixture stays meaningful if an assertion on those fields is added later.

Root cause of incident C-1 ([HEA-2150](/HEA/issues/HEA-2150)): the backup round-trip test used empty `roles`, `groups`, and `org_groups` fixtures, so the test suite remained green while the importer silently dropped every authorization entity on restore.

---

### CI enforcement (`scripts/check-test-quality.sh`)

A grep-based linter prevents re-introduction of the mechanical anti-patterns documented in this section. It runs as the first gate inside `make check` (before `clippy`, `fmt` and `test`), inside `make ci-fast` and `make ci-local-fast`, and as its own `make test-quality` step in the **`quality`** job of `.github/workflows/ci.yml` — which is in `required-summary`'s `needs:` list. A PR that introduces a banned pattern therefore fails CI with a clear error message. (Earlier revisions of this paragraph named a `check` job; `ci.yml` has no job by that name.)

**Rules (fail the build):**

| ID | Pattern | Scope | Audit cleanup |
|----|---------|-------|---------------|
| A | `assert!(<expr>.is_ok())` or `assert!(<expr>.is_err())` | `tests/`, `test-support/`, `simulation/` | HEA-567 |
| E | A raw `thread::sleep(…)` or `time::sleep(…)` (or `sleep_until`) outside `test-support/src/poll.rs` and the baseline | `tests/`, `test-support/`, `simulation/` | HEA-569, #1017 |
| I | `#[ignore = "…"]` whose message lacks an `HEA-####` tracking issue | `tests/`, `test-support/`, `simulation/`, `src/`, `benches/` | HEA-568 |
| K | `roles:`, `groups:`, or `org_groups:` field initialized to `Vec::new()` or `vec![]` in a test struct literal | `tests/`, `test-support/`, `simulation/` | HEA-2158 |

**Warn-only (does not fail):**

- `#[ignore]` whose message contains `not yet implemented` — these tend to rot. Update the message with the current blocker or remove the marker.

**No per-line exception** ([#1017](https://github.com/hearth-auth/hearth/issues/1017)). Rules A, E and K accept no marker comment: a comment is not structure. A test that needs one of these patterns is rewritten.

**Waiting for a condition (rule E).** `test-support/src/poll.rs` is the one place a test sleeps, and it chooses the poll interval. A test binary and `simulation/src/tests/mod.rs` include it with `use hearth_test_support::poll;`.

| Function | Use |
|----------|-----|
| `poll::eventually(within, async \|\| …) -> T` | Waits until the probe returns `Ok(value)` and returns the value. After `within`, fails the test with the probe's last `Err`. |
| `poll::throughout(window, async \|\| …)` | Checks that the probe returns `Ok(())` for the whole window. Fails the test on the first `Err`. |
| `poll::blocking::eventually(within, \|\| …) -> T` | `eventually` for a synchronous test or thread. |

The probe returns `Err(why_not)`, any `Debug` value, while the condition does not hold, so a timeout names what was last seen:

```rust
let leader = poll::eventually(Duration::from_secs(20), async || {
    engine.raft_metrics().and_then(|m| m.current_leader).ok_or("no leader yet")
})
.await;
```

**Baseline.** A sleep that code cannot remove yet (a fixed measurement window, an injected I/O delay) is listed in `structure/test-sleeps.baseline`, one entry per line: `<path> <function> <reason>`. The lint allows a raw sleep in that function of that file. It fails on an entry whose function holds no raw sleep (stale) or that has no reason, so the list only shrinks. A wait for a condition never goes in the baseline.

**Scope note** — `src/` `#[cfg(test)]` inline modules are intentionally NOT scanned for A/E. They were outside the [HEA-565](/HEA/issues/HEA-565) audit scope; broaden the lint after a follow-up audit, otherwise CI would fail on unaudited pre-existing patterns. Category I is scanned everywhere, and no allow-list is maintained: every `#[ignore]` must carry an `HEA-####` in its message.

> **The claim that "the codebase has zero `#[ignore]` markers today" was false and is withdrawn.**
> At `333c74e6` there are **14** `#[ignore]` attributes: 4 in `tests/abuse_phase0.rs`, 7 in
> `tests/ldap_federation.rs` (require a live LDAP server; the file was removed with LDAP support in 3.0.0), 1 in `tests/backup.rs`, 1 in
> `tests/tenant_enumeration_oracle.rs`, and 1 in `simulation/src/tests/wal_group_commit.rs`.
> Because rule I greps for the *text* `#[ignore` rather than parsing attributes, a prose comment
> that merely mentions `#[ignore]` is also flagged. Both facts matter to anyone reading the rule:
> the lint is text-based, not semantic.

Run locally with:

```bash
make test-quality          # or: bash scripts/check-test-quality.sh
```

---

## Phasing

### Day 1 (Project Scaffolding)
- Set up Cargo workspace with `tests/`, `benches/`, `fuzz/`, `simulation/` directories
- Install and configure `cargo-nextest`, `bacon`, `cargo-llvm-cov`
- Create `TestHarness` skeleton in `tests/common/mod.rs`
- Write first failing test (storage engine WAL append + read back)
- Establish `.config/nextest.toml` and `bacon.toml` configuration

### Phase 0 (Storage Engine + Basic Auth)
- Unit tests for WAL, memtable, persistence, tiered storage
- Property tests for storage engine operations (random op sequences)
- Crash-recovery simulation (real-thread tests + `FaultFs` WAL fault injection)
- Black box tests for user CRUD, session lifecycle, basic OIDC flow
- Benchmarks for core operations (token validation, session lookup, permission check)
- Adversarial tests for credential handling (timing attacks, input injection)

### Phase 1 (Full Protocol Support)
- Black box tests for all OAuth 2.0 flows (authorization code, PKCE, client credentials, device flow)
- Black box tests for WebAuthn registration and authentication
- Black box tests for magic link and TOTP flows
- OIDC conformance test suite integration — **partial.** The in-repo suite (`tests/oidc_conformance.rs`) plus one profile of the OpenID Foundation suite: the **Config OP** plan was run 2026-09-21 and **failed** (see §7). No authorization-flow profile has been run, and Hearth is not certified.
- Fuzz targets for protocol parsing (JWT, OIDC requests, SAML if applicable)
- Adversarial tests for token handling (forgery, replay, algorithm confusion)

### Phase 2+ (Clustering, SAML, SCIM)
- Cluster fault tests (partitions, leader isolation, `kill -9`, peer-link delays, node replacement) — the Jepsen layer, `make jepsen`; test list in [CONSISTENCY.md](./CONSISTENCY.md) §9
- Multi-node black box tests (replication consistency, failover behavior)
- SAML conformance tests — **not done.** SAML ships as a service provider only (the IdP side was removed in 3.0.0); coverage is `tests/saml_sp.rs` (with the XSW1–XSW8 corpus), `tests/saml_web_hardening.rs` and `tests/abuse_scim_saml.rs`, not a conformance suite
- SCIM compliance tests — **not done.** SCIM ships; coverage is `tests/scim*.rs`, not a compliance suite
- Benchmarks for clustered operations (cross-node permission check, replicated session lookup)
