# Hearth — Development Rules

Hearth is a purpose-built identity database: a single-binary Rust server for authentication, claims-based RBAC authorization, and session management with a custom embedded storage engine. Targets sub-millisecond p99 latency on the hot path.

## Ground Rules (ALWAYS follow)

### Code search — prefer Reflex

Reflex MCP tools (`mcp__reflex__*`) index this repo. Prefer them over `grep`/`glob` for finding code: `search_code` (literal text), `search_regex`, `find_references` (definition + call sites), `get_dependents` (who imports a file). Use `grep` for hidden paths (`.github/`, `.githooks/`), which Reflex does not index. On `Index not found`, run `mcp__reflex__index_project` and retry.

### Commands

| Command | What it does |
|---------|-------------|
| `make check` | clippy + fmt + structure check + nextest — run before every PR |
| `make test` | `cargo nextest run --workspace --features hearth/dev-endpoints` |
| `make test-detached` | The full suite, detached — **agents MUST use this for full runs** (see "Long-running commands") |
| `make clippy` | clippy `--all-targets -D warnings`, on `hearth` without `dev-endpoints`, then on the whole workspace with it |
| `make ci-local-fast` | Host-side mirror of PR-blocking CI — run before push |
| `make dev` | `cargo run --features dev-endpoints -- serve --dev` on `127.0.0.1:8420`, data in `./data/dev`; open `/dev` to sign in with one click; mailcatcher at `/dev/mail` |

Every other command (UI tests, coverage, load tests, seeding, scratch pruning), first-clone setup, the dev console and dev accounts, and the (automatic) release procedure: [`docs/dev/DEVELOPMENT.md`](docs/dev/DEVELOPMENT.md).

**Build prerequisites:** `PROTOC` must point to `protoc`; `buf` is required (pre-commit hook and CI); `ui/tailwindcss` for CSS changes (`make tailwind-install`); `hearth.yaml` is gitignored — copy `hearth.example.yaml`.

**`dev-endpoints`** is not a default feature: it compiles in `/admin/bootstrap`, `/dev/seed-*` and the dev admin password. A bare `cargo nextest run` compiles the bootstrap-dependent tests out — pass `--features dev-endpoints`. `--dev` storage does not fsync.

**Admin API gotchas:** every `/admin/*` route needs `X-Realm-ID` (without it: `400`, not `401`). The system realm (nil UUID) always requires MFA: in dev, sign in from `/dev` (one click, or its live TOTP code).

### UI changes

Before pushing a change to templates, admin handlers or `src/protocol/web/`, run `make ui-test-smoke` and `make ui-test-accessibility` against a running `make dev` (details in `docs/dev/DEVELOPMENT.md`).

## Reference Documents

Read these before writing code. They are the canonical source of truth.

### Normative specs — OpenSpec

What Hearth MUST do lives in `openspec/specs/<capability>/spec.md`, one capability per folder
(`openspec list --specs`). Change a spec only through an OpenSpec change (`/opsx:propose`); the
change's delta specs merge into `openspec/specs/` when it is archived. Until then, the delta
specs of the active changes in `openspec/changes/` are part of the contract too. Changes in
`openspec/parked/` are paused and are NOT part of the contract.

| Area | Capabilities |
|------|--------------|
| Identity | `credential-hashing`, `mfa-policy`, `passkey-first-login`, `password-email`, `provider-sign-in`, `required-details`, `scim-provisioning` |
| Authorization | `rbac-model`, `rbac-token-claims`, `rbac-admin-api`, `custom-permissions` |
| OAuth 2.0 / OIDC | `oidc-provider`, `client-authentication`, `dpop`, `rp-initiated-logout` |
| Agent auth | `agent-identity`, `mcp-authorization`, `delegated-authorization`, `tool-permissions`, `agent-approvals` |
| Cluster | `cluster-consistency`, `cluster-fault-testing`, `cluster-membership` |
| Other | `audit-log`, `transport-security`, `outbound-calls`, `trusted-core-surface`, `saml-sp-profile`, `sdk-support-contract`, `abuse-prevention`, `ui-routing`, `performance-budgets` |

### Contributor docs

- `docs/dev/ARCHITECTURE.md` — structural rules (MUST/SHOULD per RFC 2119).
- `docs/dev/CONSISTENCY.md` — cluster consistency model: write, read, revocation and clock promises with status, open items (G1–G9), Jepsen test mapping.
- `docs/dev/DEVELOPMENT.md` — all `make` targets, first-clone setup, dev bootstrap + browser login recipe, release cut.
- `docs/dev/TESTING.md` — eight testing layers, TDD workflow, tooling, CI tiers.
- `docs/dev/PROTO.md` — **proto authoring guide.** RPC naming, `google.api.http` conventions, `json_name`, backward-compat rules. Read before touching `proto/`.
- `docs/dev/THEME.md` — mandatory design theme for all UI code.
- `docs/guides/configuration-reference.md` — full `hearth.yaml` reference.
- `docs/vision/VISION.md` — design rationale, performance targets, competitive positioning.

## Workspace Structure

Three crates in the workspace:

| Crate | Path | Purpose |
|-------|------|---------|
| `hearth` | `.` | Main binary + library (`src/main.rs`, `src/lib.rs`) |
| `hearth-simulation` | `simulation/` | Real-thread crash-recovery simulation tests (`FaultFs`), depends on `hearth` with `features = ["test-hooks"]` |
| `xtask` | `xtask/` | Structure checks over the source tree (`make structure-check`, #1017). Not shipped. |

Generated proto code lives at `src/protocol/generated/` (gitignored, produced by `build.rs` on every `cargo build`). Proto sources at `proto/` are the single source of truth.

### Git Hooks

`make setup` enables `.githooks/`. The pre-commit hook runs `cargo fmt`, clippy and `make structure-check` on staged Rust, regenerates SDK types when `proto/**/*.proto` is staged, and rebuilds `app.css` when UI files are staged (details: `CONTRIBUTING.md`).

## Architecture

### Layer Structure

Every module in `src/lib.rs` sits on one tier of `structure/layers` (the source of truth, checked by `make structure-check`), highest first:

| Tier | Modules | Role |
|------|---------|------|
| 1 | `protocol` | Wire adapters (REST, OIDC, SAML, SCIM). Stateless, thin. |
| 2 | `config`, `backup` | `hearth.yaml` types and validation, assembly of the modules below; backup and restore. |
| 3 | `identity`, `rbac` | Domain logic (users, credentials, sessions, realms, tokens); claims-based RBAC. |
| 4 | `abuse` | Rate limits and abuse guards. |
| 5 | `webhook` | Outbound webhooks. |
| 6 | `audit` | Audit log. |
| 7 | `cluster` | Raft consensus via `openraft`. Invisible in single-node mode. |
| 8 | `storage` | WAL, memtable, SSTs, tiered storage. |
| 9 | `metrics`, `telemetry`, `codec` | Metrics, tracing export, value encoding. |
| 10 | `core` | Shared types and traits only. No logic, no state, no I/O. |

**Rules:**
- A module uses only modules on lower tiers, and `core`. Exceptions: `identity` may use `rbac` (never the reverse); `src/main.rs` and `#[cfg(test)]` code may use any module. `make structure-check` refuses other uses: move the shared item down a tier.
- A `src/**/mod.rs` holds only `mod` lines, `use` items and traits (`make structure-check`): move other items to a sibling file and `pub use` them.
- Internal types default to private. `pub(crate)` where necessary.

### Hot Path Rules

Hot path = `validate_token()`, `lookup_session()`, `lookup_user()` when data is in hot tier. Authorization is NOT on the hot path (permissions are embedded in the JWT at issue time).

Hot path code MUST obey ALL of:
1. **Zero heap allocations** (`make bench-gate` counts them) — no `Box::new`, `Vec::new`, `String::from`, `format!()`, `to_string()`. One exception: `EpochCell`'s epoch-collector bookkeeping while cells are being written (at most 1 allocation per 1,024 loads per thread; see `docs/dev/ARCHITECTURE.md` §3.2). Second exception: `lookup_user()` returns an owned copy of the user record and may allocate for it; its p99 budget (200 μs) applies instead. Do not add a shared user cache to avoid this (a stale entry can show a disabled user as active). No other allocation, amortised or not.
2. **No syscalls for reads** — serve from memory-mapped structures or in-process data.
3. **No locks on read path** — no mutexes, no `RwLock` write locks. Use epoch-based reclamation.
4. **No yielding** — MUST NOT `.await` on I/O. Complete synchronously.

Everything else (user creation, hashing, token issuance, WAL writes, admin ops) is off the hot path.

### Storage Engine

- WAL MUST be `fsync`'d before acknowledging any write. Must survive `kill -9`.
- Every storage operation requires a `RealmId` parameter (newtype, not raw string).
- All keys are prefixed with realm ID. Scans bounded to a single realm.

## TDD Workflow (Mandatory)

1. Write a failing test that describes expected behavior.
2. Run it — confirm it fails (red).
3. Write the minimal implementation to make it pass (green).
4. Refactor while keeping tests green.
5. Add a black box test through the public API if applicable.

**A PR without a test written *before* the implementation is incomplete.**

A PR that adds or changes a state machine draws its states as a Mermaid `stateDiagram-v2` in the PR body (`.github/PULL_REQUEST_TEMPLATE.md` § "State chart").

The `rules review (advisory)` check comments on a PR that changes production Rust code. Before the merge, fix each comment or reply with the reason that it is wrong.

`make test-quality` refuses false-confidence test patterns (vacuous `is_ok()`/`is_err()` asserts, unconditional sleeps, untracked ignores); the full taxonomy is in `docs/dev/TESTING.md` § "Test Quality Anti-Patterns".

### Testing Tooling

- **Test runner**: `cargo nextest` only — never `cargo test`.
- **Watch mode**: `bacon test` for TDD loop.
- **Long-running commands (agents): run them detached.** Claude Code's background-task
  monitor stops a *background* Bash command when the host's free memory is low, and it
  counts reclaimable page cache (the cargo target dir) as used. It kills
  `cargo nextest run --workspace` while tens of GB are still available. So:
  - For the full suite, use `make test-detached`. For any other command that can run
    longer than the 10-minute foreground limit (a `--workspace` build, clippy on
    `--all-targets`, `make loadtest-smoke`, `make bench-gate`), use
    `scripts/run-detached.sh run <name> -- <command>`.
  - The command then belongs to the user's systemd manager, not to the Bash tool. If the
    waiting call is stopped, the command keeps running: continue with
    `scripts/run-detached.sh wait <id>` (the id is printed at start, the log path with
    `scripts/run-detached.sh log <id>`).
  - Do **NOT** start these as `run_in_background` Bash tasks, and do **NOT** work around
    the monitor by splitting the suite into one cargo run per test binary. One
    `--workspace` pass is much faster: nextest runs every binary's tests in parallel.
  - Short, targeted runs (`--lib <filter>`, one `--test <name>`) stay in the foreground.
  - Always pass `--no-fail-fast` to a full run (`make test-detached` does).
- **No doctests.** The comment ban already refuses `///`. Runnable examples live under `examples/`.
- **Property tests**: `proptest` (256 cases dev, 10k+ CI).
- **Simulation**: real-thread crash-recovery tests (`hearth-simulation` crate) using `FaultFs` fault injection; no deterministic scheduler.
- **Black box tests**: `TestHarness` (`test-support/src/common.rs`, crate `hearth-test-support`) — in-process + server modes.

## Code Style

- `make clippy` runs `clippy::pedantic` with `-D warnings`. The allowed lints, each with its reason, are in the `Cargo.toml` lint table.
- `clippy::unwrap_used` is denied outside tests: return an error instead. `expect()` only in tests and at startup.
- Fix what a lint reports. `make structure-check` refuses a new `#[allow]` or `#[expect]`; lower `structure/allows.baseline` when you remove one.
- Leave each check as strict as it is on `main` (`make weaker-check`: `structure/`, lint tables, `clippy.toml`, `deny.toml` bans). A weaker check needs the owner, who puts the label `weaker-check-ok` on the PR; an agent asks and does not add it.
- When the owner corrects a code pattern, use the `correction-to-check` skill.
- `make fmt` checks `rustfmt.toml` (max_width=100).
- **No comments, doc comments included** (#1017). `make structure-check` allows only `// SAFETY:` and `// INVARIANT:`; `cargo run -q -p xtask -- comments strip <path>` deletes the rest.
- A file under `src/` holds at most 1,500 lines (`make structure-check`): split it by topic into sibling files.
- **No `println!`, `eprintln!`, `dbg!` or `log` crate** (clippy). Use `tracing`; CLI output uses `writeln!` on a locked `std::io::stdout()`.
- Hot path MUST NOT log at `info` or above in steady state.
- MUST NOT log passwords, tokens, keys, or PII.
- Entity IDs are newtypes: `UserId(Uuid)`, `RealmId(Uuid)`, etc. No `Deref` — use `.as_uuid()`.
- JSON has a type (`make structure-check` refuses `serde_json::Value`): derive `Serialize`/`Deserialize`, use `CustomClaims`/`ClaimValue` for caller-chosen claims and `AuditMetadata::of(&struct)` for audit metadata.
- Sensitive data (passwords, tokens, keys) wraps in `Zeroize`-on-drop types; MUST NOT implement `Debug`/`Display`/`Serialize` revealing contents.

### Error Handling

- Each layer defines its own error enum (`Error` + `Display`). `make structure-check` requires `#[non_exhaustive]` on it.
- Errors MUST NOT cross layer boundaries as concrete types — convert via `From`.
- Error messages MUST NOT contain sensitive data.

## Security

- **Signing**: Ed25519 for everything Hearth issues and validates. RS256 is permitted only for the ID tokens and logout tokens of a client that requests it via `id_token_signed_response_alg` (OIDC Core interop). RSA-SHA256 is permitted for one thing that is not a token: a SAML `AuthnRequest`, when the connector sets `sign_authn_requests`. No HS256, no `alg:none`.
- **Password hashing**: Argon2id, OWASP parameters. Off hot path.
- **Crypto**: `aws-lc-rs` or `RustCrypto`. No hand-rolled crypto. Constant-time secret comparisons.
- **Input validation**: Each layer validates its own invariants. Must not assume upstream validated.
- Every `unsafe` block and `unsafe impl` has a `// SAFETY:` comment (clippy `undocumented_unsafe_blocks` denies one without it). `src/protocol` and `src/identity` start with `#![forbid(unsafe_code)]`.
- No `lazy_static` — use `std::sync::OnceLock` or `LazyLock` (clippy pedantic `non_std_lazy_statics`).
- `Mutex` MUST NOT be held across `.await` points (clippy `await_holding_lock`).

## UI Theme (MANDATORY)

All UI code MUST comply with `docs/dev/THEME.md`. Read it before touching anything in `templates/ui/`.

**Key rules:**
- **Dark-mode only.** No light mode, no theme toggle. `tests/ui_theme_lint.rs` refuses `dark:` prefixes.
- **Color tokens** from `ui/tailwind.config.js`. `tests/ui_theme_lint.rs` refuses raw hex in `templates/ui` and `templates/dev`.
- **Typography**: Fraunces (display), Manrope (body/UI), JetBrains Mono (code/labels).
- **Ember gradient** (`btn-ember`) appears at most once per visible region.
- **Borders**: alpha-based white (`border-white/6`), not solid grays.
- **Primary text**: `graphite-50` (`#f5f1e8`), never white (`tests/ui_theme_lint.rs` refuses `text-white`).
- Rebuild Tailwind after CSS/template changes: `cd ui && ./tailwindcss -i input.css -o ../src/protocol/web/assets/app.css --minify`

## Async Model

- **Tokio only.** No other async runtime (`deny.toml` bans `async-std`, `smol`, `async-global-executor`).
- Blocking operations (file I/O, crypto hashing) use `spawn_blocking`.
- Tokio tasks start only in the files listed in `structure/spawn.owners` (checked by `make structure-check`).
- Protocol code calls identity only through `IdentityFacade` (`src/identity/facade.rs`). `make structure-check` refuses `spawn_blocking` and the engine types in `src/protocol/`.
- Config is immutable after startup — loaded into `Arc<Config>`.

## Dependency Policy

- New deps must be justified. `cargo deny check` refuses advisories, incompatible licenses (allowed: Apache 2.0/MIT/BSD/MPL-2.0) and the banned crates: other async runtimes, ORMs, and `reqwest`/OpenSSL in production (with `scripts/check-production-deps.sh`).

## Changelog Process

Every PR that ships a user-visible change **MUST** include a `CHANGELOG.md` entry written at implementation time — not after review, not at release. "User-visible" means any new or changed HTTP endpoint, config key, CLI flag, SDK surface, or security fix.

### Entry format

Entries go under `## [Unreleased]` in `CHANGELOG.md`, in the appropriate category:

| Category | When to use |
|----------|-------------|
| `### Added` | New endpoint, config key, CLI flag, feature, or SDK method |
| `### Changed` | Behavioral change to an existing surface (including breaking changes) |
| `### Fixed` | Bug fix visible to operators or integrators |
| `### Security` | Any security fix, hardening, or CVE remediation |
| `### Removed` | Deleted endpoint, config key, CLI flag, or SDK method |

Write entries from the operator/integrator perspective, not the implementation perspective. One bullet per logical change; reference the issue or PR number in parentheses when relevant (e.g., `(HEA-501)`).

### What does NOT need a changelog entry

- Refactoring with no behavior change
- Test additions or test fixes
- CI/tooling/build changes with no operator-visible effect
- Doc-only PRs

The release-cut procedure is in `docs/dev/DEVELOPMENT.md`.
