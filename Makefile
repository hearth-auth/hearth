# Hearth — Build Targets
# Requires: cargo, cargo-nextest, buf, protoc

PROTOC ?= protoc
CARGO_FLAGS ?=
BUF := buf

## The dev-only cargo feature: `POST /admin/bootstrap`, the `/dev/seed-*`
## routes and the hard-coded dev admin password. It is NOT a default feature
## (a plain `cargo build --release` / `cargo install` is a production build),
## so every target that compiles the test suite or boots `serve --dev` for a
## bootstrap-driven workflow opts in here. Package-qualified so it also works
## with `--workspace`.
DEV_FEATURES ?= --features hearth/dev-endpoints

.PHONY: setup build test test-detached test-no-dev-endpoints test-heap-profile clippy fmt miri asan kani heap-check unsafe-check leak-check test-lsan-excluded loadtest loadtest-check loadtest-smoke seed check coverage css css-check css-watch tailwind-install openapi openapi-check sdk-admin-gen sdk-admin-check sdk-conformance proto-gen proto-lint proto-format proto-format-check proto-breaking proto-check sdk-test sdk-lint test-quality structure-check weaker-check abuse-check auth-discard-check security-gate notice notice-check ci-fast bench-gate cluster-route-check cluster-smoke jepsen jepsen-binary jepsen-up jepsen-down jepsen-unit conformance-oidf conformance-oidf-check ci-standard ci-local-fast ci-local-full sdk-smoke-local dev dev-reset seed-large seed-large-reset ui-test ui-test-smoke ui-coverage-check ui-test-visual ui-test-cross-browser helm-lint helm-template monitoring-check scratch-prune scratch-prune-dry-run scratch-timer-install pentest pentest-check pentest-test

# ── Contributor Setup ─────────────────────────────────

## One-time contributor setup: enable repo-managed git hooks.
setup:
	git config core.hooksPath .githooks
	@echo "✓ Git hooks enabled (.githooks/pre-commit)"

# ── Tailwind CSS ──────────────────────────────────────

## Build Tailwind CSS (minified output → embedded asset).
## Must cd into ui/ so Tailwind resolves content paths relative to the config file.
css:
	cd ui && ./tailwindcss -i input.css -o ../src/protocol/web/assets/app.css --minify

## Watch mode for local development (auto-rebuilds on template change).
css-watch:
	cd ui && ./tailwindcss -i input.css -o ../src/protocol/web/assets/app.css --watch

## CI gate: rebuild app.css and fail if the working tree drifts.
## Catches the failure mode where templates reference a utility class
## but app.css was last rebuilt before that class was introduced.
css-check: css
	@if git diff --quiet src/protocol/web/assets/app.css; then \
		echo "✓ src/protocol/web/assets/app.css is up to date."; \
	else \
		echo "ERROR: src/protocol/web/assets/app.css is stale. Run 'make css' and commit the result."; \
		git diff --stat src/protocol/web/assets/app.css; \
		exit 1; \
	fi

## Download Tailwind standalone CLI (platform-specific).
tailwind-install:
	@mkdir -p ui
	@OS=$$(uname -s | tr '[:upper:]' '[:lower:]'); \
	ARCH=$$(uname -m); \
	case "$$OS-$$ARCH" in \
		linux-x86_64)  BIN=tailwindcss-linux-x64 ;; \
		linux-aarch64) BIN=tailwindcss-linux-arm64 ;; \
		darwin-x86_64) BIN=tailwindcss-macos-x64 ;; \
		darwin-arm64)  BIN=tailwindcss-macos-arm64 ;; \
		*) echo "Unsupported platform: $$OS-$$ARCH" && exit 1 ;; \
	esac; \
	curl -sLo ui/tailwindcss "https://github.com/tailwindlabs/tailwindcss/releases/download/v3.4.17/$$BIN" && \
	chmod +x ui/tailwindcss && \
	echo "✓ Tailwind CLI installed at ui/tailwindcss ($$BIN)"

# ── Rust ──────────────────────────────────────────────

## Local dev build (debug profile, dev endpoints compiled in). A production
## binary is `cargo build --release` with no features — see the Dockerfile.
build: css
	PROTOC=$(PROTOC) cargo build $(DEV_FEATURES) $(CARGO_FLAGS)

## Run every Rust test across both workspace crates (main + simulation)
## via nextest. Doctests are intentionally excluded — Hearth favors
## regular `#[cfg(test)] mod tests` blocks over doctest round-trips:
## same coverage, faster compile, shared helpers, single runner.
## Runnable documentation examples live under `examples/`.
test:
	PROTOC=$(PROTOC) cargo nextest run --workspace $(DEV_FEATURES) $(CARGO_FLAGS)

## The full suite, detached from the caller (scripts/run-detached.sh): one
## `--workspace` pass that Claude Code's background-task monitor cannot kill.
## Blocks until the suite ends and exits with its code; if the waiting process
## is killed, the suite keeps running — `scripts/run-detached.sh wait <id>`.
test-detached:
	scripts/run-detached.sh run test -- $(MAKE) test CARGO_FLAGS="--no-fail-fast $(CARGO_FLAGS)"

## Run the tests that only exist in a build WITHOUT `dev-endpoints` — the
## production feature set a plain `cargo build` / `cargo install` ships.
## `make test` compiles with the feature, so a `#[cfg(not(feature =
## "dev-endpoints"))]` test (e.g. "`serve --dev` says bootstrap is unavailable",
## "a dev-mode router has no /admin/bootstrap") is never even compiled there.
## CI runs this in the `no-dev-endpoints` job. The test binaries are
## discovered, not listed: every tests/*.rs holding such a test, plus the
## manifest guard. The cli tests spawn `target/debug/hearth`, which this same
## featureless invocation builds.
NO_DEV_TEST_FILES := $(sort tests/default_feature_set.rs $(shell grep -l 'cfg(not(feature = "dev-endpoints"))' tests/*.rs))
test-no-dev-endpoints:
	PROTOC=$(PROTOC) cargo nextest run --package hearth --no-fail-fast --no-tests=fail \
		$(foreach f,$(NO_DEV_TEST_FILES),--test $(basename $(notdir $(f)))) $(CARGO_FLAGS)

## Run the tests of the `heap-profile` build (#445): jemalloc's heap profiler, for
## memory soaks. Release builds do not carry the feature, so no other target
## compiles these tests. CI runs this in the `no-dev-endpoints` job.
test-heap-profile:
	PROTOC=$(PROTOC) cargo nextest run --package hearth --no-fail-fast --no-tests=fail \
		--features heap-profile --bin hearth --test heap_profile -E 'test(heap_profile)' \
		$(CARGO_FLAGS)

## Lint both feature sets: the production one (no `dev-endpoints`, what a plain
## `cargo build` ships) and the dev one the test suite compiles under. Each
## hides code from the other, so a single pass leaves one surface unlinted.
## The second pass takes the whole workspace, so a changed signature that breaks
## the simulation or test-support is refused here. The first one must not: the
## simulation turns on `test-hooks`, which the production build does not have.
clippy:
	PROTOC=$(PROTOC) cargo clippy --all-targets $(CARGO_FLAGS) -- -D warnings
	PROTOC=$(PROTOC) cargo clippy --workspace --all-targets $(DEV_FEATURES) $(CARGO_FLAGS) -- -D warnings

## `make loadtest` — that's the whole contract. Nothing else is required: no
## running server, no bootstrap, no seed, no ARGS, no env vars, no free port.
## It builds a release Hearth, boots a throwaway instance on a free loopback
## port, seeds a deterministic corpus, runs the Goose journeys, writes
## report.json + HTML, and tears the server down.
##
## Optional env-var tuning only (defaults always produce a valid report):
## `make loadtest MODE=ramp`. Optional advanced/attach usage via ARGS invokes
## the binary directly: `make loadtest ARGS="--help"` (see loadtest/README.md).
loadtest:
ifeq ($(strip $(ARGS)),)
	PROTOC=$(PROTOC) loadtest/scripts/run-loadtest.sh
else
	PROTOC=$(PROTOC) cargo run --release --manifest-path loadtest/Cargo.toml $(CARGO_FLAGS) -- $(ARGS)
endif

## Check the loadtest crate: typecheck + clippy + unit tests.
## Unit tests cover LoadContext construction and scenario weights — a pure
## cargo check cannot catch runtime "no live tokens" aborts (HEA-1991).
##
## Clippy is NOT optional here (production-readiness task 26.32, audit
## https://github.com/hearth-auth/hearth/blob/4d9dda1f5b514891e90dadeffb03d1a026af4e51/reports/subsystem-audit-fuzz-loadtest-2026-09-21.md L-7). The crate is in the
## root Cargo.toml's `exclude` list, so `make clippy --all-targets` over the
## workspace never reaches it and for its whole life nothing in the repo linted
## it. `cargo clippy --manifest-path loadtest/Cargo.toml --all-targets -- -D
## warnings` was red at HEAD with three dead_code errors — one of which was
## `SeedClient::revoke`, the zero-caller function behind L-5's phantom
## `--revoked-frac` parameter. The lint would have named the defect outright.
loadtest-check:
	PROTOC=$(PROTOC) cargo check --manifest-path loadtest/Cargo.toml $(CARGO_FLAGS)
	PROTOC=$(PROTOC) cargo clippy --manifest-path loadtest/Cargo.toml --all-targets $(CARGO_FLAGS) -- -D warnings
	PROTOC=$(PROTOC) cargo nextest run --manifest-path loadtest/Cargo.toml $(CARGO_FLAGS)

## Run a short loadtest smoke against a fresh dev instance (CI gate, HEA-1991).
## Small corpus (500 users total), 20 concurrent Goose users, 15 s — enough to
## prove the harness is alive without taking CI minutes. Corpus knobs keep
## build+seed time short; USERS_PER_REALM=50 keeps the token pool small.
##
## Exit code (GA audit M20): the harness now exits non-zero whenever
## report.json says "pass": false. The smoke sets
## HEARTH_LOADTEST_LATENCY_ADVISORY=true (the `--latency-advisory` flag), so it
## FAILS on an erroring journey (exit 1) but only REPORTS a latency-budget
## breach: 15 s on a shared CI runner cannot hold the sub-ms HTTP budgets, and
## a gate that flaps on runner noise gets ignored. `make loadtest` does not set
## it — there a pass:false report exits 3.
loadtest-smoke:
ifeq ($(strip $(ARGS)),)
	PROTOC=$(PROTOC) USERS=20 RUN_TIME=15s HEARTH_LOADTEST_LATENCY_ADVISORY=true \
	  CORPUS_ACME=200 CORPUS_GLOBEX=150 CORPUS_INITECH=100 CORPUS_UMBRELLA=50 \
	  USERS_PER_REALM=50 SEED_WAIT=120 \
	  loadtest/scripts/run-loadtest.sh
else
	PROTOC=$(PROTOC) cargo run --release --manifest-path loadtest/Cargo.toml $(CARGO_FLAGS) -- $(ARGS)
endif

## Seed a deterministic, parameterized corpus onto a running dev Hearth and
## write a JSON seed-handle (HEA-1789). Requires a dev instance already running
## (`make dev`); pass params via ARGS, e.g.
## `make seed ARGS="--realms 1 --users-per-realm 500 --sessions-frac 0.5"`.
## For a large multi-subject corpus, boot `make seed-large` first, then attach
## with `make seed ARGS="--target-host http://127.0.0.1:8420 ..."`.
## The seed-handle holds live tokens — keep it out of git (loadtest/reports/).
seed:
	PROTOC=$(PROTOC) cargo run --release --manifest-path loadtest/Cargo.toml $(CARGO_FLAGS) -- seed $(ARGS)

## Run test coverage locally (requires cargo-llvm-cov + cargo-nextest).
## Install: cargo install cargo-llvm-cov && rustup component add llvm-tools-preview
## Output: coverage/html/index.html  coverage/lcov.info
coverage:
	mkdir -p coverage
	PROTOC=$(PROTOC) cargo llvm-cov nextest \
		--workspace \
		$(DEV_FEATURES) \
		--ignore-filename-regex 'src/protocol/generated/' \
		--html \
		--output-dir coverage/html \
		--lcov \
		--output-path coverage/lcov.info
	@echo ""
	@echo "✓ HTML report: coverage/html/index.html"
	@echo "✓ LCOV data:   coverage/lcov.info"

fmt:
	cargo fmt --all --check

## Run all Rust checks (clippy + fmt + structure check + test-quality guardrail + tests).
##
## Every gate runs to completion and reports its own result. The exit code
## reflects the worst result, not the first. Prerequisite-style chaining
## (`check: clippy fmt test-quality test`) aborted the whole target on the
## first failure, so a denied clippy lint meant `cargo fmt --check` and the
## test suite never executed on that commit (audit 2026-08-28 §1, §2.3).
check:
	@failed=""; \
	for gate in clippy fmt structure-check test-quality test; do \
	  echo ""; \
	  echo "===> make $$gate"; \
	  if $(MAKE) --no-print-directory $$gate; then \
	    echo "===> $$gate: PASS"; \
	  else \
	    echo "===> $$gate: FAIL"; \
	    failed="$$failed $$gate"; \
	  fi; \
	done; \
	echo ""; \
	if [ -n "$$failed" ]; then \
	  echo "make check: FAILED gates:$$failed"; \
	  exit 1; \
	fi; \
	echo "make check: all gates passed"

## Grep-based guardrail against false-confidence test patterns
## (weak is_ok/is_err asserts, unconditional sleeps, untracked #[ignore]).
## See docs/dev/TESTING.md § "Test Quality Anti-Patterns" and HEA-571.
test-quality:
	@bash scripts/check-test-quality.sh

## Comment ban, doc comments included (#1017), in the paths listed in structure/comments.paths,
## tokio tasks only in the owner files listed in structure/spawn.owners, no blocking pool
## or IdentityEngine, its domain traits (src/identity/api/) and identity::prelude in
## src/protocol/ (the async IdentityFacade owns them), no untyped JSON
## (serde_json::Value, json!) in the paths listed in structure/json-value.paths, and every module
## uses only the modules below it in structure/layers.
structure-check:
	@status=0; \
	cargo run -q -p xtask -- comments check || status=1; \
	cargo run -q -p xtask -- spawns check || status=1; \
	cargo run -q -p xtask -- blocking check || status=1; \
	cargo run -q -p xtask -- layers check || status=1; \
	cargo run -q -p xtask -- json check || status=1; \
	cargo run -q -p xtask -- sizes check || status=1; \
	cargo run -q -p xtask -- errors check || status=1; \
	cargo run -q -p xtask -- locks check || status=1; \
	cargo run -q -p xtask -- mod-rs check || status=1; \
	cargo run -q -p xtask -- allows check || status=1; \
	exit $$status

## Refuses a change that makes a structure check weaker than it is on WEAKER_BASE
## (#1017): a new allow, owner, exception or layer edge, or a lint or check that
## is gone. In CI, the owner approves such a change with the label weaker-check-ok.
WEAKER_BASE ?= origin/main
weaker-check: ## Refuse a change that weakens a structure check
	cargo run -q -p xtask -- weaker check $(WEAKER_BASE)

# ── Unsafe code (docs/dev/ARCHITECTURE.md §9.2) ────────────────

## §9.2: all `unsafe` MUST be covered by Miri tests where feasible, and by
## address-sanitizer runs in CI. Hearth cannot be built for Miri
## (aws-lc-sys and zstd-sys are C), so unsafe-check/ compiles each source file
## that holds `unsafe` on its own, with its unit tests, on the nightly its
## rust-toolchain.toml pins (rustup installs it on first use).
## tests/unsafe_check_harness.rs keeps that list and its lockfile honest.
## CI: `make miri asan` in the `unsafe-code` job, `make heap-check` in `quality`.

## Scheduler seeds Miri explores per test; AddressSanitizer and heap-check passes.
MIRI_SEEDS ?= 0..4
ASAN_RUNS ?= 20
HEAP_CHECK_RUNS ?= 3

HOST_TRIPLE = $(shell rustc -vV | sed -n 's/^host: //p')
HOST_TRIPLE_ENV = $(shell echo '$(HOST_TRIPLE)' | tr 'a-z-' 'A-Z_')

## What `make heap-check` runs: EpochCell's own tests and those of every cell
## built on it — the hot tier, block cache, memtable (reads racing a flush),
## the engine's flush-vs-read races, the identity caches and their shard map —
## plus the process-isolated contract test. The one test left out times puts,
## which heap checking slows by design.
HEAP_CHECK_FILTER = binary(epoch_cell_hot_path) \
	| test(/^core::epoch_cell::/) \
	| test(/^identity::engine::sharded_cache::/) \
	| test(/^identity::engine::tests::(claims_cache|session_cache|realm_status_cache|token_claims_cache|signing_key_cache)/) \
	| test(/^storage::(tiered|block_cache)::/) \
	| (test(/^storage::memtable::/) & !test(=storage::memtable::tests::put_cost_does_not_scale_with_occupancy)) \
	| test(/^storage::engine::tests::(concurrent_writes_during_flush_are_not_lost|a_scan_never_misses|a_key_scan_never_misses)/)

## Miri, Tree Borrows: a data race, a use-after-free or an aliasing violation
## in the unsafe modules' tests is an error. Leaks are not: EpochCell's epoch
## collector is a static, and never frees its own bags at exit.
miri: ## Run the unsafe modules' unit tests under Miri
	cd unsafe-check && MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-ignore-leaks -Zmiri-many-seeds=$(MIRI_SEEDS)" \
	  cargo miri nextest run --locked --no-fail-fast

## Kani bounded proofs of the storage formats (src/storage/**/proofs.rs): the
## WAL entry codec and the SST entry, block, index, filter and
## footer-key codecs round-trip, and their decoders return Ok or Err for every
## input up to each harness's bound. `-Z stubbing` replaces fmt::format, whose machinery
## CBMC cannot finish on. Needs cargo-kani (`cargo install --locked
## kani-verifier && cargo kani setup`); CI's `kani` job pins its version.
kani: ## Run the Kani proofs of the WAL and SST formats
	PROTOC=$(PROTOC) cargo kani -p hearth --lib -Z stubbing

## The same tests natively under AddressSanitizer (LeakSanitizer included), at
## full stress size, with real threads and real preemption, ASAN_RUNS times.
asan: ## Run the unsafe modules' unit tests under AddressSanitizer
	cd unsafe-check && RUSTFLAGS="-Zsanitizer=address" \
	  cargo nextest run --locked --no-fail-fast --target $(HOST_TRIPLE) --stress-count $(ASAN_RUNS)

## Hearth's own tests of the cells built on EpochCell, under glibc heap checking
## (scripts/heap-check-runner.sh), HEAP_CHECK_RUNS times. `--retries 0`: a
## retry would turn a heap error that fires one run in three into a pass.
##
## `--workspace`, as `make test` has it, so that after `make check` this builds
## nothing. The simulation crate turns on hearth's `test-hooks` feature, and a
## hearth-only selection resolves hearth without it: different units, and cargo
## compiles hearth and its lib tests a second time (checked with
## `cargo +nightly test --no-run -Z unstable-options --unit-graph`).
## `package(hearth)` keeps the simulation crate's tests out.
heap-check: ## Run EpochCell's consumers' concurrency tests under glibc heap checking
	CARGO_TARGET_$(HOST_TRIPLE_ENV)_RUNNER="$(CURDIR)/scripts/heap-check-runner.sh" \
	  PROTOC=$(PROTOC) cargo nextest run --workspace $(DEV_FEATURES) --lib --test epoch_cell_hot_path \
	  --retries 0 --no-fail-fast --stress-count $(HEAP_CHECK_RUNS) $(CARGO_FLAGS) \
	  -E 'package(hearth) & ($(HEAP_CHECK_FILTER))'

## All three. Each runs to completion and reports; the exit code is the worst.
unsafe-check: ## Run Miri, AddressSanitizer and heap checking over the unsafe code
	@failed=""; \
	for gate in miri asan heap-check; do \
	  echo ""; \
	  echo "===> make $$gate"; \
	  if $(MAKE) --no-print-directory $$gate; then \
	    echo "===> $$gate: PASS"; \
	  else \
	    echo "===> $$gate: FAIL"; \
	    failed="$$failed $$gate"; \
	  fi; \
	done; \
	echo ""; \
	if [ -n "$$failed" ]; then \
	  echo "make unsafe-check: FAILED gates:$$failed"; \
	  exit 1; \
	fi; \
	echo "make unsafe-check: all gates passed"

# ── Leaks (#445) ───────────────────────────────────────────────────────────

## The whole suite under LeakSanitizer. LSan checks each test process at exit
## and fails it (exit 23) for any heap block that no pointer reaches: a
## reference cycle, a forgotten value, or memory a data structure lost track
## of (the crossbeam-skiplist `range` leak of #445). tests/graceful_shutdown.rs
## stops the LSan-built server binary with SIGTERM and expects exit 0, so the
## server's clean shutdown is checked too. On the nightly that
## unsafe-check/rust-toolchain.toml pins: -Zsanitizer exists only there.
##
## No debug info: about 22 GiB for every test binary instead of about 80, and
## the symbol table still names each frame (decode with `addr2line -f -C`).
## LSAN_FILTER leaves out LSAN_EXCLUDED: the tests that measure glibc's
## allocator, which LSan replaces. `make test-lsan-excluded` runs exactly those
## tests on stable. On a PR, CI runs the suite once, as leak-check, plus
## test-lsan-excluded; on main it also runs `make test` on stable.
LSAN_TOOLCHAIN = $(shell sed -n 's/^channel = "\(.*\)"/\1/p' unsafe-check/rust-toolchain.toml)
LSAN_EXCLUDED = binary(memtable_flush_memory) | (binary_id(hearth::bin/hearth) & test(capped_malloc_arenas))
LSAN_FILTER ?= not ($(LSAN_EXCLUDED))
leak-check: ## Run the whole suite under LeakSanitizer
	RUSTFLAGS="-Zsanitizer=leak" CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
	  PROTOC=$(PROTOC) cargo +$(LSAN_TOOLCHAIN) nextest run --workspace --target $(HOST_TRIPLE) \
	  $(DEV_FEATURES) --profile lsan --no-fail-fast $(CARGO_FLAGS) -E '$(LSAN_FILTER)'

## Builds only the two targets that hold LSAN_EXCLUDED. nextest exits non-zero
## when the filter matches no test, so a rename cannot make this a silent pass.
## `--workspace`, as heap-check uses: the simulation crate turns on hearth's
## `test-hooks` feature, so a `-p hearth` selection builds hearth a second time.
test-lsan-excluded: ## Run, on stable, the tests that leak-check leaves out
	PROTOC=$(PROTOC) cargo nextest run --workspace $(DEV_FEATURES) \
	  --test memtable_flush_memory --bin hearth --no-fail-fast $(CARGO_FLAGS) \
	  -E '$(LSAN_EXCLUDED)'

## §3.41 adversarial test-quality gate: every A-N row in the abuse-prevention
## plan (openspec/specs/abuse-prevention/spec.md) must have at least one
## adversarial test in tests/abuse_*.rs that references the row identifier.
## Rollback: set SKIP_ABUSE_COVERAGE_CHECK=1 (see scripts/check-abuse-coverage.sh).
abuse-check:
	@bash scripts/check-abuse-coverage.sh

## Guard: auth results in protocol handler files must never be discarded (HEA-1657).
## Fails on `let _auth`, `let _ = extract_admin_auth(...)`, or unbound auth calls in
## src/protocol/http/admin.rs and src/protocol/http/admin/*.rs.
auth-discard-check: ## Lint for discarded authentication results (HEA-1657)
	@bash scripts/tests/check-auth-discard.test.sh
	@bash scripts/check-auth-discard.sh

## Guard: the ROPC (RFC 6749 §4.3) password grant must be absent from both the
## config allowlist (VALID_GRANT_TYPES) and the HTTP token dispatch. Config and
## dispatch drifted apart once already — see HEA-1862.
security-gate: ## Assert the ROPC password grant is unreachable (HEA-1814/1816/1862)
	@bash scripts/check-ropc-ban.sh

## Guard: every publish job must wait for a green verdict on its own commit
## (audit 2026-08-28 blockers B2 §4.8#1 and B6 §4.12#1). The container image,
## the Helm chart and seven SDK releases published from a red commit; the
## v1.6.11 image and chart went out 37 minutes before release validation wrote
## "Release is NOT cleared to publish". Runs in ci.yml's filter job.
publish-gate-check: ## Assert no release channel publishes ahead of its verdict
	@bash scripts/check-publish-gating.sh
	@bash scripts/tests/check-publish-gating.test.sh
	@bash scripts/tests/await-green-commit.test.sh

## Guard: the release-validation summary must report what the suite actually
## did (audit 2026-08-28 §4.8#6 and §4.12#9). The old inline parser could not
## read nextest's coloured output, so a completed 4-failure suite was reported
## as "suite did not complete". Runs in ci.yml's filter job.
validation-summary-check: ## Assert the release-validation summary parser is honest
	@bash scripts/tests/summarize-nextest.test.sh

## Guard: the generated-SDK freshness check must be reachable from every path
## that can cause drift (audit 2026-08-28 §4.8#8). It used to sit behind
## `make check` in a job gated on the `rust` filter, which names codegen's
## inputs but not its outputs. Runs in ci.yml's proto-freshness job.
proto-freshness-check: ## Assert nothing can drift generated SDK types past the PR gate
	@bash scripts/check-proto-freshness-gate.sh
	@bash scripts/tests/check-proto-freshness-gate.test.sh
	@bash scripts/tests/proto-orphan-check.test.sh

## Guard: the attribution freshness key must move on a licence change and stay
## put on the release's own version bump (audit 2026-08-28 §4.8#10).
attribution-key-check: ## Assert the THIRD_PARTY_LICENSES freshness key is honest
	@bash scripts/tests/attribution-key.test.sh

## Guard: every command in the release-verification guide must execute, and the
## README's install step must verify something an attacker cannot forge
## (audit 2026-08-28 §4.8#12). Runs in ci.yml's filter job.
verify-docs-check: ## Assert the documented release-verification path works
	@bash scripts/check-release-verification-docs.sh
	@bash scripts/tests/check-release-verification-docs.test.sh

## Guard: every code path and route the external pentest scope names must exist
## (#642). Runs in ci.yml's filter job.
pentest-scope-check: ## Assert the pentest scope names only real paths and routes
	@python3 scripts/check-pentest-scope.py
	@bash scripts/tests/check-pentest-scope.test.sh

## Guard: the cargo-mutants survivor budget file is live, and the budget check
## can fail (#641). Runs in ci.yml's filter job. The mutation run is nightly.
mutants-budget-check: ## Assert the mutants budget file is live and its check can go red
	@python3 -I scripts/check-mutants-budget.py --check-config
	@bash scripts/tests/check-mutants-budget.test.sh

## Guard: the SLSA provenance generator must still be the commit we reviewed
## (audit 2026-08-28 §4.8#13). Upstream refuses a @<sha> reference, so the pin
## lives in .github/slsa-generator.pin. Needs network. Runs in ci.yml's filter
## job and as a hard gate in release.yml's validation job.
slsa-pin-check: ## Assert the SLSA generator tag still resolves to the reviewed commit
	@bash scripts/check-slsa-generator-pin.sh
	@bash scripts/tests/check-slsa-generator-pin.test.sh

## Guard: every directive in a shipped systemd unit must sit in a section
## systemd actually reads (audit 2026-08-28 §4.8#14). Runs in ci.yml's filter job.
systemd-check: ## Assert shipped systemd units have no silently-ignored directives
	@bash scripts/check-systemd-units.sh
	@bash scripts/tests/check-systemd-units.test.sh

## Guard: the Dockerfile must not describe a build other than the one it
## defines (audit 2026-08-28 §4.8#15). Runs in ci.yml's filter job.
dockerfile-claims-check: ## Assert the Dockerfile's checkable claims are true
	@bash scripts/check-dockerfile-claims.sh
	@bash scripts/tests/check-dockerfile-claims.test.sh

## Guard: scanner configuration must not claim coverage it does not have
## (audit 2026-08-28 §4.8#16, §4.12#15). Runs in ci.yml's filter job.
scanner-coverage-check: ## Assert every scanner gate and suppression is live
	@bash scripts/check-scanner-coverage.sh
	@bash scripts/tests/check-scanner-coverage.test.sh

## Guard: a shipped compose file must not source an env file this repo does not
## define the scope of (audit 2026-08-28 §4.8#17). Runs in ci.yml's filter job.
compose-env-check: ## Assert shipped compose files source only scoped env files
	@bash scripts/check-compose-env-scope.sh
	@bash scripts/tests/check-compose-env-scope.test.sh

## Guard: the shipped alert rules pass their promtool unit tests, and every
## dashboard query parses (#648). Runs in ci.yml's filter job. Needs promtool
## on PATH (or $PROMTOOL), or Docker for the pinned Prometheus image.
monitoring-check: ## Check deploy/monitoring alert rules and dashboard with promtool
	@bash scripts/check-monitoring.sh
	@bash scripts/tests/check-monitoring.test.sh

## Guard: every verification job must reach the one required check
## (audit 2026-08-28 §4.12#12). Runs in ci.yml's filter job.
required-summary-check: ## Assert every CI job can fail the required check
	@bash scripts/check-required-summary-coverage.sh
	@bash scripts/tests/check-required-summary-coverage.test.sh

## Guard: ci.yml's docs-only routing must mean "every changed file is
## documentation", not "any changed file is" — the any-match form skipped the
## security job on every PR that touched a .md file (GA audit M19). Runs in
## ci.yml's filter job.
docs-only-filter-check: ## Assert docs-only skips the scanners only on documentation-only PRs
	@bash scripts/check-docs-only-filter.sh
	@bash scripts/tests/check-docs-only-filter.test.sh

## Guard: a script that boots `serve --dev` must control which config the
## server reads (audit 2026-08-28 §4.12#13). Runs in ci.yml's filter job.
dev-config-isolation-check: ## Assert every serve --dev launch is config-isolated
	@bash scripts/check-dev-server-config-isolation.sh
	@bash scripts/tests/check-dev-server-config-isolation.test.sh

## Guard: a declared nextest profile must be selected somewhere, or it is a
## comment (audit 2026-08-28 §4.12#18). Runs in ci.yml's filter job.
nextest-profile-check: ## Assert every declared nextest profile is selected
	@bash scripts/check-nextest-profile-live.sh
	@bash scripts/tests/check-nextest-profile-live.test.sh

# ── Proto ─────────────────────────────────────────────

## Generate SDK types from .proto files (TypeScript + Go).
proto-gen:
	cd proto && $(BUF) generate

## Lint .proto files against STANDARD rules.
proto-lint:
	cd proto && $(BUF) lint

## Format .proto files in-place (run before committing).
proto-format:
	cd proto && $(BUF) format -w

## Check proto formatting without modifying files (CI gate).
proto-format-check:
	cd proto && $(BUF) format --diff --exit-code

## Check for backwards-incompatible proto changes vs main.
proto-breaking:
	cd proto && $(BUF) breaking --against '../.git#branch=origin/main,subdir=proto'

## Verify generated SDK code is up-to-date with .proto files.
proto-check:
	@echo "Checking generated code is up-to-date..."
	cd proto && $(BUF) generate
	@bash scripts/proto-orphan-check.sh
	@if git diff --quiet sdks/typescript/src/generated sdks/go/generated docs/api/openapi_proto_derived.swagger.json; then \
		echo "Generated code is up-to-date."; \
	else \
		echo "ERROR: Generated code is out of date. Run 'make proto-gen' and commit."; \
		git diff --stat sdks/typescript/src/generated sdks/go/generated; \
		exit 1; \
	fi

# ── OpenAPI ───────────────────────────────────────────

## (Re)generate docs/api/openapi.json from proto-derived + supplement sources.
## Requires: python3 + PyYAML.  On Nix machines it finds pyyaml from the store;
## elsewhere it installs it via pip (quiet, user-level).
openapi:
	@python3 -c "import yaml" 2>/dev/null \
	  || nix-shell -p python3Packages.pyyaml --run true 2>/dev/null \
	  || pip3 install --user --quiet pyyaml
	@if command -v nix-shell >/dev/null 2>&1 && ! python3 -c "import yaml" 2>/dev/null; then \
		nix-shell -p python3Packages.pyyaml --run "python3 scripts/merge_openapi.py"; \
	else \
		python3 scripts/merge_openapi.py; \
	fi

## CI gate: regenerate and fail if docs/api/openapi.json is stale.
openapi-check: openapi
	@if git diff --quiet docs/api/openapi.json; then \
		echo "✓ docs/api/openapi.json is up to date."; \
	else \
		echo "ERROR: docs/api/openapi.json is stale. Run 'make openapi' and commit the result."; \
		git diff --stat docs/api/openapi.json; \
		exit 1; \
	fi

## Regenerate each SDK's admin client from docs/api/openapi.json
## (sdks/<sdk>/gen-admin.sh; generators pinned per SDK). Commit the result.
sdk-admin-gen:
	bash scripts/sdk-admin-gen.sh

## CI gate: regenerate and fail if a committed generated admin client is stale.
sdk-admin-check:
	bash scripts/sdk-admin-gen.sh --check

# ── License Attribution ───────────────────────────────

## Regenerate THIRD_PARTY_LICENSES from the current Cargo.lock (requires cargo-about).
## Also updates THIRD_PARTY_LICENSES.sha256 for the staleness check.
## Run after any dependency update: `cargo update && make notice`.
##
## The stored key is scripts/attribution-key.sh, NOT a whole-file hash of
## Cargo.lock. Audit 2026-08-28 §4.8#10: the workspace's own packages are
## entries in that file, so every release version bump changed the hash and
## failed the gate with nothing attributable to regenerate.
notice:
	@command -v cargo-about >/dev/null 2>&1 || cargo install cargo-about --features cli
	cargo about generate about.hbs -o THIRD_PARTY_LICENSES
	@echo "$$(bash scripts/attribution-key.sh)  Cargo.lock (third-party packages only)" \
		> THIRD_PARTY_LICENSES.sha256
	@echo "✓ THIRD_PARTY_LICENSES regenerated. Commit both files if the tree changed."

## CI gate: fail if THIRD_PARTY_LICENSES is stale relative to Cargo.lock.
## Does not regenerate — just checks the stored attribution key.
notice-check:
	@if [ ! -f THIRD_PARTY_LICENSES ]; then \
		echo "ERROR: THIRD_PARTY_LICENSES missing. Run 'make notice' and commit."; \
		exit 1; \
	fi
	@if [ ! -f THIRD_PARTY_LICENSES.sha256 ]; then \
		echo "ERROR: THIRD_PARTY_LICENSES.sha256 missing. Run 'make notice' and commit."; \
		exit 1; \
	fi
	@STORED=$$(awk '{print $$1}' THIRD_PARTY_LICENSES.sha256); \
	CURRENT=$$(bash scripts/attribution-key.sh); \
	if [ "$$STORED" != "$$CURRENT" ]; then \
		echo "ERROR: THIRD_PARTY_LICENSES is stale (a third-party dependency changed)."; \
		echo "       Run 'make notice' and commit both files."; \
		echo "       stored:  $$STORED"; \
		echo "       current: $$CURRENT"; \
		exit 1; \
	fi
	@echo "✓ THIRD_PARTY_LICENSES is up to date."

# ── SDK Tests ─────────────────────────────────────────

## Run TypeScript and Go SDK integration tests.
sdk-test:
	cd sdks/typescript && PROTOC=$(PROTOC) npm test
	cd sdks/go && PROTOC=$(PROTOC) go test ./...

## Run every SDK's linter and formatter check — the lint steps of CI's sdk-* jobs.
## Needs each SDK's dev dependencies installed (npm ci, composer install,
## uv sync --locked --extra dev, with its .venv/bin on PATH) and golangci-lint v2.12.2 on PATH.
sdk-lint:
	cd sdks/go && golangci-lint run ./...
	cd sdks/python && ruff check . && ruff format --check .
	cd sdks/php && composer analyse
	cd sdks/typescript && npm run lint && npm run format:check

# ── CI Tiers ──────────────────────────────────────────

## CI fast tier: lint + fmt + structure check + proto lint + css freshness + test-quality + §3.41 abuse gate (every commit).
ci-fast: fmt clippy structure-check proto-lint css-check test-quality abuse-check security-gate

## CI benchmark gate: compile and run hot-path perf threshold gates.
##
## Five bench binaries run in sequence; each asserts p50/p99 and (where
## applicable) per-call allocation targets before Criterion sampling begins.
## Non-zero exit fails the Standard CI tier. Together they lock the §2 Big-O
## endpoint baseline (E1/E2/E7) in CI so hot-path regressions are caught
## automatically (HEA-1776).
##
## rbac_check gates (E7):
##   resolve_permissions p99 ≤ 1 ms
##   hasPermission p99       ≤ 1 µs
##   hasPermission allocs    ≤ 0 allocs/call (zero-alloc proof)
##
## session_lookup gates (E2, HEA-1776):
##   session lookup p99      ≤ 1 ms  (1×runner headroom over 100 µs prod target)
##   session lookup allocs   ≤ 0 allocs/call (warm-path zero-alloc proof)
##
## storage_gate gates:
##   storage hot-tier lookup   p50 ≤ 10 µs, p99 ≤ 100 µs
##   session lookup by ID      p50 ≤ 10 µs, p99 ≤ 100 µs
##   user lookup by ID         p50 ≤ 20 µs, p99 ≤ 200 µs
##   user lookup by email      p50 ≤ 20 µs, p99 ≤ 200 µs
##
## demotion_latency gates:
##   pre-demotion read p99     ≤ 500 µs
##   during-demotion read p99  ≤ 500 µs
##   post-demotion read p99    ≤ 500 µs
##
## validate_token gates (HEA-739):
##   validate_token latency    p99 ≤ 1 ms  (1×runner headroom over 500 µs production target)
##   validate_token allocs     = 0 allocs/call (zero-alloc proof; MAX_ALLOCS_PER_CALL
##                             in benches/validate_token.rs — the gate fails on any
##                             allocation, not above a ceiling)
bench-gate:
	PROTOC=$(PROTOC) cargo bench --bench rbac_check $(CARGO_FLAGS)
	PROTOC=$(PROTOC) cargo bench --bench session_lookup $(CARGO_FLAGS)
	PROTOC=$(PROTOC) cargo bench --bench storage_gate $(CARGO_FLAGS)
	PROTOC=$(PROTOC) cargo bench --bench demotion_latency $(CARGO_FLAGS)
	PROTOC=$(PROTOC) cargo bench --bench validate_token $(CARGO_FLAGS)

## Cluster admin route presence gate: builds the binary, starts it in single-node dev mode,
## and verifies every route documented in docs/guides/clustering.md returns non-404.
## Routes return 503 in single-node mode (expected); 404 means the route is not registered.
cluster-route-check:
	@bash scripts/check-cluster-routes.sh

## Raft cluster operational smoke test + chaos validation (Gap C-1, HEA-1323).
##
## Runs the full in-process cluster simulation suite:
##   - AC-1: network partition and convergence
##   - AC-2: leader kill and re-election
##   - AC-3: rolling restart with zero read errors
##   - AC-4: snapshot catch-up for a cold follower
##   - AC-5: leader kill mid-write-sequence (committed writes never lost)
##   - AC-6: WAL replay after node crash
##   - AC-7: write contention across two sequential leadership changes
##
## All tests run in-process (no real ports, no TLS). Exit 1 if any scenario fails.
## Estimated runtime: ~60 s on a laptop (election timeouts dominate).
cluster-smoke:
	PROTOC=$(PROTOC) cargo nextest run --package hearth-simulation --test-threads=1 $(CARGO_FLAGS) -E 'test(~simulation)'

## Jepsen test cluster (openspec change `cluster-jepsen-harness`): one control
## container and five privileged hearth nodes, from jepsen/docker/compose.yaml.
## `jepsen-up` builds and starts them, then proves `ssh <node> true` from the
## control container on all five nodes. `jepsen-down` removes the containers
## and their volumes (the SSH key pair and the Maven cache).
JEPSEN_COMPOSE := docker compose -f jepsen/docker/compose.yaml

## `jepsen-binary` builds the shipped image from the root Dockerfile (bookworm,
## no `dev-endpoints`, cached registry and target) and copies its hearth binary
## to jepsen/docker/.build/hearth, which the control container sees at
## /jepsen/docker/.build/hearth. The Jepsen `db` setup uploads it to each node.
## hearth.sha256 records where the binary came from: a run refuses any binary
## that does not match it, because a dev build run without --dev looks like a
## production build from outside (spec: "The harness is pointed at a dev binary").
jepsen-binary:
	docker build -t hearth-jepsen-binary .
	mkdir -p jepsen/docker/.build
	rm -f jepsen/docker/.build/hearth jepsen/docker/.build/hearth.sha256
	id=$$(docker create hearth-jepsen-binary) \
		&& docker cp "$$id:/usr/local/bin/hearth" jepsen/docker/.build/hearth; \
		status=$$?; docker rm "$$id" > /dev/null; exit $$status
	cd jepsen/docker/.build && sha256sum hearth > hearth.sha256

jepsen-up:
	$(JEPSEN_COMPOSE) up -d --build --wait
	$(JEPSEN_COMPOSE) exec -T control jepsen-ssh-check

jepsen-down:
	$(JEPSEN_COMPOSE) down -v --remove-orphans

## `jepsen-unit` runs the Jepsen project's unit tests (`lein test`) in the
## control container. The Jepsen workflow runs it before the suite.
jepsen-unit: jepsen-up
	$(JEPSEN_COMPOSE) exec -T control jepsen-run unit

## `make jepsen` runs the whole suite; `make jepsen TEST=<name>` runs one
## catalog test (comma-separate several). TIME_LIMIT is each test's fault
## phase in seconds. It classifies every result against
## jepsen/expectations.edn and fails only on a FAIL (xfail and xpass do not).
TIME_LIMIT ?= 300
jepsen: jepsen-binary jepsen-up
	$(JEPSEN_COMPOSE) exec -T control jepsen-run suite --time-limit $(TIME_LIMIT) \
		$(if $(TEST),--only $(TEST))

## OpenID Foundation conformance suite (#639): the Config OP, Basic OP and
## Dynamic OP plans against a production-mode Hearth (`serve -c`, TLS, a real
## KEK) in Docker, from a pinned suite tag. Per release and on demand, not per
## PR. `make conformance-oidf PLAN=config` runs one plan; IMAGE=<image> tests
## that image instead of a build of the working tree. Exit 1 on any failed
## condition. See docs/dev/TESTING.md §7.
conformance-oidf:
	bash scripts/conformance-oidf.sh $(if $(PLAN),--plan $(PLAN)) $(if $(IMAGE),--image $(IMAGE))

## Guard: the OIDF script must refuse dev mode and must fail on a failed
## condition. No Docker. Runs in ci.yml's filter job.
conformance-oidf-check: ## Assert the OIDF conformance script's guards can go red
	@bash scripts/conformance-oidf.sh --check-config
	@bash scripts/tests/conformance-oidf.test.sh

## CI standard tier: fast + tests + SDK tests + proto breaking + perf gate + cluster route check (merge).
ci-standard: ci-fast test proto-breaking sdk-test proto-check bench-gate cluster-route-check

## Host-side reproduction of PR-blocking CI checks (~5 min cold).
## Mirrors the seven checks that gate every PR: test-quality, check (clippy+fmt+structure+nextest),
## css-check, proto-check, cargo deny, sdk-conformance, and sdk-smoke.
## For full reproduction including workflow files and matrix legs: make ci-local-full
ci-local-fast: ## Run host-side checks that mirror PR-blocking CI (~5 min)
	@echo "==> test-quality"              && $(MAKE) test-quality
	@echo "==> abuse-check (§3.41)"       && $(MAKE) abuse-check
	@echo "==> auth-discard-check (HEA-1657)" && $(MAKE) auth-discard-check
	@echo "==> check (clippy + fmt + structure + nextest)" && $(MAKE) check
	@echo "==> test-no-dev-endpoints"     && $(MAKE) test-no-dev-endpoints
	@echo "==> miri + asan (unsafe-check/, §9.2)" && $(MAKE) miri asan
	@if [ "$$(uname -s)" = Linux ]; then \
	  echo "==> heap-check (§9.2)" && $(MAKE) heap-check; \
	else \
	  echo "==> heap-check: SKIPPED on $$(uname -s) — glibc heap checking needs Linux; CI's quality job runs it"; \
	fi
	@echo "==> css-check"                && $(MAKE) css-check
	@echo "==> proto-check"              && $(MAKE) proto-check
	@echo "==> notice-check"             && $(MAKE) notice-check
	@echo "==> cargo deny"               && cargo deny check
	@echo "==> sdk-conformance"          && bash scripts/check-sdk-conformance.sh
	@echo "==> sdk-smoke-local"          && $(MAKE) sdk-smoke-local
	@echo ""
	@echo "ci-local-fast OK. For full reproduction (workflow files, toolchain drift),"
	@echo "run: make ci-local-full"

## Full container reproduction of PR-blocking GHA workflows via nektos/act (~10-15 min cold).
## Requires act: brew install act | mise install act | gh extension install nektos/gh-act
## Catches bugs ci-local-fast cannot: workflow-file errors, toolchain drift, missing install steps.
## See CONTRIBUTING.md § "Full container CI reproduction (ci-local-full)" for details.
ci-local-full: ## Run PR-blocking workflows in containers via act (~10-15 min)
	@command -v gh >/dev/null || { echo "gh CLI not found. Install: https://cli.github.com"; exit 1; }
	@gh extension list 2>/dev/null | grep -q 'nektos/gh-act' || { echo "gh-act extension not found. Install: 'gh extension install nektos/gh-act'"; exit 1; }
	gh act pull_request \
	  --verbose \
	  -W .github/workflows/ci.yml \
	  -W .github/workflows/sdk-smoke.yml \
	  --artifact-server-path /tmp/act-artifacts

## Build hearth, boot --dev on a random free port, run TS + Go SDK example
## smoke checks, then tear down. Called by ci-local-fast; safe to run standalone.
sdk-smoke-local: ## Build hearth, boot --dev, run TS + Go SDK examples, tear down
	@bash scripts/sdk-smoke-local.sh

## Shared SDK conformance harness: boot --dev, run sdks/conformance/scenarios.yaml
## through all four SDK runners, fail on any difference (sdks/conformance/README.md).
sdk-conformance:
	@bash scripts/sdk-conformance.sh

## Run Hearth in local dev mode with persistent storage (./data/dev).
## Data survives restarts. Use `make dev-reset` to wipe it.
## Emails are captured in-process — mailcatcher inbox at http://127.0.0.1:8420/dev/mail
## No Docker required.
dev:
	HEARTH_DEV_DATA_DIR=./data/dev cargo run $(DEV_FEATURES) -- serve --dev

## Wipe the persistent dev data directory (irreversible).
dev-reset:
	rm -rf ./data/dev
	@echo "Dev data wiped. Run make dev for a fresh start."

## Seed a large multi-realm demo instance into ./data/demo, then serve it.
## Realms, roles, groups, OAuth clients, and per-realm user counts all come
## from examples/large-scale-demo/hearth.yaml (gated by `demo.enabled: true`).
## First run seeds millions of users (use --release; takes a while); later runs
## are instant thanks to a per-realm sentinel. Browse at http://127.0.0.1:8420
## and log in as user0000001@acme.demo / DemoPassw0rd!
seed-large:
	HEARTH_DEV_DATA_DIR=./data/demo cargo run --release $(DEV_FEATURES) -- serve --dev \
		--config examples/large-scale-demo/hearth.yaml

## Wipe the large demo data directory (forces a fresh re-seed).
seed-large-reset:
	rm -rf ./data/demo
	@echo "Demo data wiped. Run make seed-large to re-seed."

# ── Helm ──────────────────────────────────────────────

HELM ?= helm
HELM_CHART := deploy/helm/hearth
# The config checksum is ignored: release-bump.sh changes the version labels that
# it covers, and the ConfigMap itself is in the snapshot.
HELM_SNAPSHOT_DIFF := diff -I '^ *checksum/config: [0-9a-f]*$$'

## Lint the Hearth Helm chart. Exits non-zero on any warning or error.
helm-lint:
	@command -v $(HELM) >/dev/null 2>&1 || (echo "ERROR: helm not found — install Helm 3.10+ (https://helm.sh/docs/intro/install/)" && exit 1)
	$(HELM) lint $(HELM_CHART)

## Render Helm templates and diff against committed snapshots.
## Fails if rendered output differs from deploy/helm/hearth/tests/*.yaml.
## To update snapshots after intentional chart changes: make helm-template UPDATE=1
helm-template:
	@command -v $(HELM) >/dev/null 2>&1 || (echo "ERROR: helm not found — install Helm 3.10+ (https://helm.sh/docs/intro/install/)" && exit 1)
	@if [ "$(UPDATE)" = "1" ]; then \
		echo "Updating Helm snapshots..."; \
		$(HELM) template hearth $(HELM_CHART) --namespace hearth \
			> $(HELM_CHART)/tests/default.yaml; \
		$(HELM) template hearth $(HELM_CHART) -f $(HELM_CHART)/values-prod.yaml --namespace hearth \
			> $(HELM_CHART)/tests/prod.yaml; \
		echo "✓ Snapshots updated: $(HELM_CHART)/tests/"; \
	else \
		$(HELM) template hearth $(HELM_CHART) --namespace hearth \
			| $(HELM_SNAPSHOT_DIFF) $(HELM_CHART)/tests/default.yaml - \
			|| { echo "ERROR: default.yaml snapshot drift. Run: make helm-template UPDATE=1"; exit 1; }; \
		$(HELM) template hearth $(HELM_CHART) -f $(HELM_CHART)/values-prod.yaml --namespace hearth \
			| $(HELM_SNAPSHOT_DIFF) $(HELM_CHART)/tests/prod.yaml - \
			|| { echo "ERROR: prod.yaml snapshot drift. Run: make helm-template UPDATE=1"; exit 1; }; \
		echo "✓ Helm snapshots match."; \
	fi
	@echo "Checking that helm uninstall keeps the data volume..."
	@$(HELM) template hearth $(HELM_CHART) --show-only templates/pvc.yaml \
		| grep -qE '^ +"?helm\.sh/resource-policy"?: keep$$' \
		|| (echo "ERROR: the PVC has no 'helm.sh/resource-policy: keep' annotation, so helm uninstall deletes all data." && exit 1)
	@echo "Checking single-writer guard (replicaCount > 1 must fail to render)..."
	@if $(HELM) template hearth $(HELM_CHART) --set replicaCount=2 --namespace hearth >/dev/null 2>&1; then \
		echo "ERROR: chart rendered with replicaCount=2. Hearth is single-writer (exclusive"; \
		echo "       data_dir lock, HEA-2107) — a second replica on the ReadWriteOnce PVC"; \
		echo "       crash-loops with AlreadyLocked. Restore the guard in templates/deployment.yaml."; \
		exit 1; \
	fi
	@echo "✓ replicaCount > 1 is rejected at render time."

# ── UI Tests ──────────────────────────────────────────
#
# All ui-test-* targets delegate browser setup to tests/ui/pw-run.sh.
# That script handles cross-platform detection automatically:
#   NixOS   → re-invokes itself inside nix-shell (transparent, no pre-step needed)
#   Debian  → npx playwright install --with-deps chromium
#   macOS   → npx playwright install chromium
# Just run the target — no manual nix-shell entry required.

## Run the full UI test suite: smoke + regression + components + destructive.
## Requires a running dev server (make dev).
## HTML report: tests/ui/reports/html/
ui-test:
	@command -v node >/dev/null 2>&1 || (echo "ERROR: node not found — install Node.js 22+" && exit 1)
	cd tests/ui && npm install
	cd tests/ui && npx wait-on http://127.0.0.1:8420/health --timeout 30000
	bash tests/ui/pw-run.sh test \
		--project=smoke --project=flows --project=regression \
		--project=components --project=destructive --project=accessibility

## Run the Playwright crawler smoke suite against a running dev server.
## Waits up to 30 s for the server, then crawls all nav-reachable pages.
## HTML report: tests/ui/reports/html/   Manifest: tests/ui/reports/crawl-manifest.json
ui-test-smoke:
	@command -v node >/dev/null 2>&1 || (echo "ERROR: node not found — install Node.js 22+" && exit 1)
	cd tests/ui && npm install
	cd tests/ui && npx wait-on http://127.0.0.1:8420/health --timeout 30000
	bash tests/ui/pw-run.sh test --project=smoke

## Diff crawl-manifest.json vs declared GET routes in web/mod.rs.
## Emits reports/coverage-gaps.txt (non-blocking — exits 0 even when gaps exist).
## Requires ui-test-smoke to have run first.
ui-coverage-check:
	cd tests/ui && npx tsx scripts/extract-routes.ts
	cd tests/ui && npx tsx scripts/coverage-check.ts || true

## Run axe-core accessibility audit against a running dev server.
## Critical/serious violations fail the run; minor/moderate are logged as warnings.
## HTML report: tests/ui/reports/html/   Axe JSONs: tests/ui/reports/axe-*.json
ui-test-accessibility:
	@command -v node >/dev/null 2>&1 || (echo "ERROR: node not found — install Node.js 22+" && exit 1)
	cd tests/ui && npm install
	cd tests/ui && npx wait-on http://127.0.0.1:8420/health --timeout 30000
	bash tests/ui/pw-run.sh test --project=accessibility

## Run the exploratory deep crawl against a running dev server.
## Discovers forms and pagination links; writes reports/deep-crawl-gaps.txt.
ui-test-exploratory:
	@command -v node >/dev/null 2>&1 || (echo "ERROR: node not found — install Node.js 22+" && exit 1)
	cd tests/ui && npm install
	cd tests/ui && npx wait-on http://127.0.0.1:8420/health --timeout 30000
	bash tests/ui/pw-run.sh test --project=exploratory

## Run visual regression baselines against a running dev server.
## First run generates snapshots/; subsequent runs diff against them.
## To lock/update baselines: make ui-test-visual UPDATE=1
## HTML report: tests/ui/reports/html/
ui-test-visual:
	@command -v node >/dev/null 2>&1 || (echo "ERROR: node not found — install Node.js 22+" && exit 1)
	cd tests/ui && npm install
	cd tests/ui && npx wait-on http://127.0.0.1:8420/health --timeout 30000
	@if [ "$(UPDATE)" = "1" ]; then \
		bash tests/ui/pw-run.sh test --project=visual --update-snapshots; \
	else \
		bash tests/ui/pw-run.sh test --project=visual; \
	fi

## Run smoke + flows + regression suite against Firefox and WebKit browsers.
## Requires a running dev server. pw-run.sh installs all three browsers platform-aware.
## Note: Firefox/WebKit on NixOS require additional nixpkgs packages beyond shell.nix defaults.
ui-test-cross-browser:
	@command -v node >/dev/null 2>&1 || (echo "ERROR: node not found — install Node.js 22+" && exit 1)
	cd tests/ui && npm install
	cd tests/ui && npx wait-on http://127.0.0.1:8420/health --timeout 30000
	@if command -v apt-get >/dev/null 2>&1; then \
		cd tests/ui && npx playwright install --with-deps chromium firefox webkit; \
	else \
		cd tests/ui && npx playwright install chromium firefox webkit; \
	fi
	@failed=0; for browser in chromium firefox webkit; do \
		echo "── $$browser"; \
		UI_BROWSER=$$browser bash tests/ui/pw-run.sh test --project=smoke --project=flows --project=regression || failed=1; \
	done; exit $$failed

# ── Scratch Retention ─────────────────────────────────

## Prune stale /scratch cargo target dirs and temp files (HEA-2198).
## Retention: target-hea-* > 7d, other target-* > 14d, /scratch/tmp > 7d.
## Sweeps the shared active target with cargo sweep sweep --time 14 (non-destructive).
## To schedule: run make scratch-timer-install (installs systemd user timer, daily 03:00).
scratch-prune:
	bash scripts/scratch-retention.sh

## Preview what scratch-prune would delete, without removing anything.
scratch-prune-dry-run:
	bash scripts/scratch-retention.sh --dry-run

## Install systemd user timer that runs scratch-prune daily at 03:00.
## Idempotent: safe to re-run after script updates.
scratch-timer-install:
	mkdir -p ~/.config/systemd/user
	cp scripts/systemd/hearth-scratch-retention.service ~/.config/systemd/user/
	cp scripts/systemd/hearth-scratch-retention.timer    ~/.config/systemd/user/
	systemctl --user daemon-reload
	systemctl --user enable --now hearth-scratch-retention.timer
	systemctl --user list-timers hearth-scratch-retention.timer

## Run a local Shannon AI pentest against a production-mode Hearth container.
## Needs Docker, Node and a configured ~/.shannon/config.toml (see pentest/README.md).
## Reports go to $HEARTH_PENTEST_REPORTS (default ~/hearth-pentest-reports), never
## the repo. The scan runs over an hour and executes real exploits.
pentest:
	bash pentest/run-pentest.sh all

## Bring the target up and validate the Shannon login flow only, then stop.
## Cheap; use it before a full pentest to confirm sign-in and TLS work.
pentest-check:
	bash pentest/run-pentest.sh check

## Run the pentest harness unit tests (no Docker, no Shannon).
pentest-test:
	bash pentest/test_run_pentest.sh
