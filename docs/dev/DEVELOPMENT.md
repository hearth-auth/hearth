# Development Reference

Commands, local setup and dev-server recipes for working on Hearth. The rules every change
must follow are in [`CLAUDE.md`](../../CLAUDE.md); contributor process is in
[`CONTRIBUTING.md`](../../CONTRIBUTING.md).

## First Commands After Clone

```bash
make setup          # enables repo-managed git hooks (.githooks/)
make tailwind-install  # downloads Tailwind standalone CLI to ui/tailwindcss
```

## Development Commands

| Command | What it does |
|---------|-------------|
| `make check` | clippy + fmt + structure check + nextest — run before every PR |
| `make test` | `cargo nextest run --workspace --features hearth/dev-endpoints` (PROTOC env var required) |
| `make test-detached` | The full suite in one `--workspace` pass, detached from the caller — **agents MUST use this (or `scripts/run-detached.sh`) for any long run**; see "Long-running commands" in `CLAUDE.md` |
| `make test-no-dev-endpoints` | Runs the tests that only compile WITHOUT `dev-endpoints` (the production feature set) — CI job `no-dev-endpoints` |
| `make clippy` | `cargo clippy --all-targets -- -D warnings`, on `hearth` without `dev-endpoints`, then on the whole workspace with it |
| `make fmt` | `cargo fmt --all --check` |
| `make structure-check` | Comment ban, doc comments included (#1017), in the paths listed in `structure/comments.paths`. `cargo run -q -p xtask -- comments strip <path>` deletes every banned comment under a path. Tokio tasks only in the owner files listed in `structure/spawn.owners`. No `spawn_blocking`, no `IdentityEngine`, no engine trait declared in `src/identity/api/` and no `identity::prelude` in `src/protocol/`: protocol code awaits `IdentityFacade` (`src/identity/facade.rs`). Every module uses only the modules below it in `structure/layers`. No untyped JSON (`serde_json::Value`, `Map`, `json!`, `to_value`, `from_value`) in the paths listed in `structure/json-value.paths`, except in the owner files listed in `structure/json-value.owners`. No tracked `src/**/*.rs` file over 1,500 lines; `structure/file-size.baseline` lists the older oversized files with their ceilings and only shrinks. A `src/**/mod.rs` holds only module declarations, `use` items and traits; `structure/mod-rs.baseline` lists the older files with their item counts and only shrinks (`cargo run -q -p xtask -- mod-rs baseline` prints the current counts). Every `pub enum` in `src/` whose name ends in `Error` carries `#[non_exhaustive]`. No new `#[allow(...)]` or `#[expect(...)]` in any tracked `.rs` file; `structure/allows.baseline` lists the older allows per file and lint and only shrinks (`cargo run -q -p xtask -- allows baseline` prints the current counts) |
| `make weaker-check` | Refuses a change that makes a structure check weaker than on `origin/main` (#1017): a new or higher allow, ceiling, task owner, JSON owner, test sleep or layer edge; an enforced path, lint level, lint attribute, `clippy.toml` entry, `deny.toml` ban or check that is gone. CI runs it on every PR with code changes. To approve one, the owner puts the label `weaker-check-ok` on the PR and re-runs the `lint` job. It does not compare the code of the checks in `xtask/` |
| `make kani` | Kani proofs of the WAL and SST codecs (`src/storage/**/proofs.rs`): round-trip and no panic on any input up to each harness's bound. Needs `cargo install --locked kani-verifier && cargo kani setup` (about 2 GB). The run needs up to about 7 GB of memory; CI job `kani` |
| `make build` | Tailwind CSS + `cargo build --features hearth/dev-endpoints` |
| `make css` | Rebuilds `src/protocol/web/assets/app.css` from Tailwind |
| `make css-check` | CI gate — fails if app.css is stale |
| `bacon test` | TDD watch loop (configured in `bacon.toml`) |
| `make ui-test-smoke` | Playwright crawler smoke against a running dev server |
| `make ui-test-accessibility` | axe-core scan — critical/serious = FAIL, minor/moderate = WARN |
| `make ui-test-exploratory` | Deep crawl with pagination + form discovery (fails on a broken page) |
| `make ui-coverage-check` | Diff crawl manifest vs declared routes → `reports/coverage-gaps.txt` |
| `make ui-test-visual` | Visual regression baselines; `UPDATE=1` locks new snapshots |
| `make ui-test-cross-browser` | Smoke + flows + regression on Chromium, Firefox, WebKit |
| `make ci-local-fast` | Host-side mirror of PR-blocking CI (8 checks, ~5 min) — run before push |
| `make ci-local-full` | Full container reproduction via `act` (~10-15 min) — use when `ci-local-fast` passes but CI fails, or when editing workflow files |
| `make sdk-smoke-local` | Build hearth, boot `--dev`, run TS + Go SDK example smokes, tear down |
| `cd sdks/php && composer test` | Run PHP SDK unit tests (smoke-test the PHP SDK locally) |
| `make seed` | Seed a deterministic corpus onto a running dev instance for load tests — pass params via `ARGS` (see `loadtest/README.md`) |
| `make loadtest` | Run the `hearth-loadtest` Goose harness against a seeded instance; writes JSON + HTML reports. Nightly/pre-release only, **not** a per-PR gate (`loadtest/README.md`) |
| `make coverage` | Line + branch coverage via `cargo-llvm-cov` → `coverage/html/index.html` + `coverage/lcov.info`. Requires `cargo install cargo-llvm-cov` + `rustup component add llvm-tools-preview`. |
| `make scratch-prune` | Prune stale `/scratch` cargo target dirs and temp files (HEA-2198). Retention: `target-hea-*` > 7 d, other `target-*` > 14 d, `/scratch/tmp` > 7 d. |
| `make scratch-prune-dry-run` | Preview what `scratch-prune` would remove without deleting anything. |
| `make scratch-timer-install` | Install a systemd user timer that runs `scratch-prune` daily at 03:00. Idempotent. |

## UI Test Pre-commit Workflow

Before pushing a PR that touches templates, admin handlers, or any `src/protocol/web/` code:

```bash
# 1. Start the dev server (leave running in a separate terminal)
make dev

# 2. In another terminal, run the crawler smoke + accessibility scan
make ui-test-smoke           # ~30 s — crawls all nav-reachable pages
make ui-test-accessibility   # ~60 s — axe-core audit on major pages

# 3. Review any gaps between declared routes and crawled pages
make ui-coverage-check       # writes tests/ui/reports/coverage-gaps.txt

# 4. Optionally run the exploratory deep crawl (pagination + forms)
make ui-test-exploratory
```

Reports land in `tests/ui/reports/`:
- `html/` — full Playwright HTML report (open in browser for traces + screenshots)
- `crawl-manifest.json` — every page visited with pass/fail status
- `axe-*.json` — per-page axe-core violation details
- `coverage-gaps.txt` — routes declared in `web/mod.rs` but not crawled
- `deep-crawl-manifest.json` / `deep-crawl-gaps.txt` — exploratory run output

**Build prerequisites:**
- `PROTOC` env var must point to `protoc` (or set `make PROTOC=protoc check`).
- `buf` is **required** — install via `brew install bufbuild/buf/buf` or https://buf.build/docs/installation. The pre-commit hook and CI both invoke it.
- `ui/tailwindcss` must be present for CSS changes (`make tailwind-install`).
- `hearth.yaml` is **gitignored** — copy from `hearth.example.yaml`.

## Quick Start

```bash
make dev
```

Then open **http://127.0.0.1:8420/dev** (the startup panel prints the link) and click
**Sign in** on the account you want. That is the whole local sign-in.

`make dev` runs `cargo run --features dev-endpoints -- serve --dev` on `127.0.0.1:8420`, with
persistent data in `./data/dev` (`make dev-reset` wipes it). The first visit to `/dev` creates the
dev accounts, so a fresh data directory needs no bootstrap call and no setup link.

`dev-endpoints` is **not** a default cargo feature: it compiles in the dev console,
`/admin/bootstrap`, the `/dev/seed-*` routes and the hard-coded dev passwords, so a plain
`cargo build --release` is a production build without them. `make dev`, `make build`,
`make test`, `make check`, bacon and CI opt in; a bare `cargo nextest run` compiles the
bootstrap-dependent tests out (pass `--features dev-endpoints` to run them). `serve --dev` on a
featureless binary logs a warning that these routes are unavailable.

`--dev` auto-enables the in-process **mailcatcher** email transport. All outbound emails are
captured and visible at `http://127.0.0.1:8420/dev/mail` (its password is in the startup panel).
No Docker or external mail server needed.

## Dev console and dev accounts (dev-only)

`/dev` lists the two dev accounts:

| Account | Signs in to | Password |
|---------|-------------|----------|
| `admin@hearth.test` | the admin console (`/ui/admin`), system realm | `HearthTest123!` |
| `admin@dev.local` | the `dev-realm` tenant (`/ui/realms/dev-realm/login`) | `HearthDev123!` |

For each account the page shows:

- **Sign in** — opens a browser session counted as having proved a second factor, then
  redirects to the console (or the realm home). No TOTP code is typed.
- The **current TOTP code** (it refreshes every 30 seconds), the TOTP secret and a QR code, for
  testing the real password-plus-TOTP sign-in.
- A fresh **API access token** (valid 15 minutes; reload for a new one) and the **realm ID**
  for the `X-Realm-ID` header.

The console answers only under `--dev` and only to a loopback client, like every dev endpoint.
A form post from another site cannot use its **Sign in** button.

If `/dev` reports that the accounts could not be set up, the data directory predates the
current code: run `make dev-reset` and reload.

### Admin API from a shell

Copy a token and the realm ID from `/dev`, then:

```bash
# X-Realm-ID is MANDATORY on every /admin/* route — without it the call answers
# 400 {"error":"missing X-Realm-ID header"}, not 401.
curl -s -H "Authorization: Bearer <token>" -H "X-Realm-ID: <realm-id>" \
  http://127.0.0.1:8420/admin/realms
```

The `admin@dev.local` token is scoped to `dev-realm` and answers `403` on cross-realm
operations. The `admin@hearth.test` token carries the system-realm identity and can manage any
realm (for example, rotate another realm's signing key).

### Scripted bootstrap (CI, SDK and UI test harnesses)

Scripts that need tokens without a browser call `POST /admin/bootstrap` on a fresh data
directory. It creates the same accounts and returns, on the **first call only**, the passwords
and TOTP secrets with the tokens:

```bash
BOOTSTRAP=$(curl -sf -X POST http://127.0.0.1:8420/admin/bootstrap)
jq -r '.realm_id, .access_token, .system_access_token' <<< "$BOOTSTRAP"
```

Use `jq ... <<< "$BOOTSTRAP"` (or `printf '%s'`), not `echo "$BOOTSTRAP" | jq`: zsh's `echo`
turns the `\n` escapes inside the JSON strings into line breaks, and `jq` then refuses the input.

Once the accounts exist (after a first bootstrap, or a visit to `/dev`), a call without a token
answers `401`. A re-bootstrap needs the Bearer token of an earlier call, returns fresh tokens,
and never changes a password:

```bash
curl -sf -X POST http://127.0.0.1:8420/admin/bootstrap -H "Authorization: Bearer <access_token>"
```

When the accounts were set up from `/dev`, there is no first-call response to reuse.
`GET /dev/credentials` returns the same fields as the bootstrap response, with fresh tokens and
both TOTP secrets, under the same `--dev` and loopback gates. The UI test harness
(`tests/ui/fixtures/bootstrap.ts`) falls back to it when a re-bootstrap answers `401`.

## Release-cut procedure

Releases are automatic. Do not tag by hand.

- `semantic-release` (`.github/workflows/semantic-release.yml`) releases `main` once a day, at
  6:17 AM EST (7:17 AM EDT). To release before then, start it by hand:
  `gh workflow run semantic-release.yml --ref main`. One release holds all the commits since the
  last tag. It reads each squash-merge title (Conventional Commits): `fix:` cuts a patch, `feat:`
  a minor, a `!` or `BREAKING CHANGE` a major. `docs:`, `chore:`, `ci:` and the like cut no release.
- It first waits for `main`'s CI on the head commit of `main` (`required-summary`). If CI failed for an
  infrastructure reason (a rate limit, no runner), re-run the failed jobs with
  `gh run rerun <id> --failed`, then re-run the release.
- A merge by a bot (Dependabot auto-merge merges as `github-actions[bot]`) starts no workflow on
  `main`. When such a merge is the head of `main`, the release finds no `required-summary` and
  stops after 120 minutes with `No verdict from 'required-summary' within 7200s`. `ci.yml` has no
  `workflow_dispatch`. Merge a PR with a user token (that push starts main CI), let CI pass, then
  re-run the release.
- The `v*` tag triggers `release.yml` (signed binaries, SBOM, provenance), `docker.yml` and
  `helm.yml`. The SDK tags (`sdk-ts-v*`, `sdks/go/v*`, `sdk-python-v*`) trigger
  their publish workflows.
- When the GitHub Release is published, the `Open the release PR` job of `release.yml` runs
  `scripts/release-pr.sh`. It opens the PR `chore(release): vX.Y.Z` from the branch
  `release/next`, with auto-merge (squash) on. The PR moves the `CHANGELOG.md` `## [Unreleased]`
  entries of that release under `## [X.Y.Z] — date`, pins the README install docs, and sets the
  `Cargo.toml`, `Cargo.lock` and `Chart.yaml` versions. Its title cuts no release. A later release
  replaces an unmerged release PR.
- If a build or start job of `release.yml` fails or gets no machine (macOS machines are scarce), the tag has
  published packages but no downloads and no release PR. When the run has ended, restart its failed
  jobs: `gh run rerun <run id> --failed`.
- `release/next` starts from the current `main`. Only the entries that were under
  `## [Unreleased]` at the tag move (`scripts/changelog_cut.py`); an entry merged after the tag
  stays there. On each later `CHANGELOG.md` change on `main`, `release-pr-refresh.yml` runs
  `scripts/release-pr.sh --refresh`. It rebuilds the PR on the new `main` when the merge of the
  open PR gives another tree: a conflict, or a clean merge that puts a later entry under the new
  version.
- Until the release PR merges, `scripts/check-readme-version.sh` fails every other PR, because the
  README pins still name the previous release. If the release PR is missing, re-run that job.
  `scripts/release-bump.sh vX.Y.Z` makes the same file edits in your work tree.

Write `CHANGELOG.md` entries under `## [Unreleased]` with each PR (see `CLAUDE.md`). Do not add
version headings by hand: the release PR adds them.
