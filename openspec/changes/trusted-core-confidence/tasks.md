## 0. Freeze and order

- [x] 0.1 Archive `scope-trim-trusted-core` first — done: `scope-trim-trusted-core` archived
- [x] 0.2 Add the feature-freeze rule and its end condition to `CONTRIBUTING.md` (design decision 1)
  - Done during `scope-trim-trusted-core` task 14.4.
- [x] 0.3 `README.md` and `docs/STATUS.md`: say Hearth is not yet production-ready, and name the open gates (the "A gate is open" scenario)
  - `docs/STATUS.md` (the confidence-gates row) and a note under the release note at the top of `README.md`. The open gate on 2026-12-04: the external pentest (group 5). Update both when a gate changes.

## 1. Known defects carried from the scope trim (allowed under the freeze)

- [x] 1.1 `amr`: no flow fills `amr_values` since the SMS removal, so TOTP and passkey logins emit no `amr` claim. Red test per login method, then fill it (`src/identity/oidc.rs`)
  - Fixed by #619 in PR #656 (`b34ebc7e`).
- [x] 1.2 The HTTP device grant answers `401` for `invalid_dpop_proof`; RFC 9449 §5 says `400`. Red test, then fix
  - Fixed by #626 in PR #722 (`29d67272`).
- [x] 1.3 `/authorize` answers an unsupported `response_mode` as `invalid_request` with the description `unsupported_response_mode`. Decide the right error, red test, fix
  - Fixed by #628 in PR #728 (`935acc99`). Decision: the error stays `invalid_request` with the description `unsupported_response_mode` (RFC 6749 §4.1.2.1 has no `unsupported_response_mode` code).
- [x] 1.4 The engine's `authorize()` ignores a JAR's `response_mode` (RFC 9101 §4). Red test, then fix
  - Fixed by #628 in PR #728 (`935acc99`).
- [x] 1.5 An `UPDATE_PASSWORD` required action followed by consent bounces to login (the password change revokes the session, and the resume issues no new cookie). Red test, then fix
  - Fixed by #627 in PR #725 (`9507aa38`).
- [x] 1.6 `HEARTH_ABUSE_CHALLENGE_REQUIRED` is documented but never emitted. Emit it or delete it from the docs
  - Already true before this change: PR #404 (`3af06628`, 2026-10-05) emits it from every challenged API sign-in, and `tests/abuse_captcha.rs` asserts it.
- [x] 1.7 `/admin/realms` answers `405` before authentication. Red test (unauthenticated caller gets the auth error), then fix
  - Fixed by #623 in PR #719 (`1e1814d6`).
- [x] 1.8 `allow_reserved_permissions: true` is set only by tests. Decide: remove the key, or document it
  - First decision (#637): document it, and never read it from serialized input (`serde(skip)`).
  - Final decision (owner, 2026-11-07): remove it. Reserved `hearth.*` permissions exist only in seed roles. A new `hearth.export` seed role lets an operator give export rights to a sub-admin, and the backup tests now assign seed roles.
- [x] 1.9 `cargo deny` warns about unused license allowances. Remove them
  - Removed `MPL-2.0` and `Unicode-DFS-2016` from `deny.toml` (#637).
- [x] 1.10 The startup warning when a realm sets `mfa: optional` is not asserted by a test. Add the assertion
  - `tests/mfa_policy.rs::serve_warns_at_startup_about_a_realm_with_mfa_off` starts `hearth serve` and checks the warning (#637).

## 2. External OIDC conformance

- [x] 2.1 `scripts/conformance-oidf.sh` and `make conformance-oidf`: pinned suite tag, Docker stack, `serve -c` with TLS and a real KEK, refuses `--dev`, exits non-zero on any failed condition
  - Suite `release-v5.3.4` (commit `23353b36`). Guard self-test `scripts/tests/conformance-oidf.test.sh` runs in ci.yml's filter job (#639).
- [x] 2.2 Run Config OP; confirm the RS256 failure from 2026-09-21 is gone
  - 2026-11-08: 39 conditions passed, 0 failed, 1 warning (`resource_indicators_supported`, task 2.4). `OIDCCCheckDiscEndpointIdTokenSigningAlgValuesSupported` passes (#639).
- [x] 2.3 Run Basic OP and Dynamic OP; fix each failure with a red test first
  - 2026-11-08: both plans run (Basic OP only with the PKCE check off, in a diagnostic image). Fixed: #778, #779, #786 and #787. Open: PKCE decision #780, form POST #781, `max_age` / `prompt=login` #782, code reuse #783, Dynamic OP scope #784, assertion without `client_id` #785.
  - 2026-11-14: Basic OP passes with the release code: 1744 conditions passed, 0 failed; each warning and skip has a recorded decision (`reports/oidf-conformance-2026-11-14.md`). #780 to #783 and #785 are closed. Dynamic OP is not a goal (owner decision 2026-11-11 on #784, option 1): the report records its failures as known, and a run of the plan checks for regressions only, not as a gate.
- [x] 2.4 Record each warning and its decision (design Open Question 1 for `resource_indicators_supported`)
  - `scripts/conformance-oidf/expected-warnings.json` and `expected-skips.json`; each entry has a decision. `resource_indicators_supported`: KEEP, Open Question 1 stays open for the owner.
- [x] 2.5 Write the run report under `reports/`, and update `docs/dev/TESTING.md` §7
  - `reports/oidf-conformance-2026-11-08.md`.
- [x] 2.6 Add the run to `docs/release-runbook.md` as a release step
  - Config OP must exit 0; Basic OP and Dynamic OP are regression checks until the owner decides (#780, #784).

## 3. Entry-point invariant registry

- [x] 3.1 Survey every entry point that creates a session or issues a token: HTTP routes (login forms, passkey, magic link, TOTP step, social and SAML callbacks, `/token` grants, device grant, token exchange) and CLI commands
- [x] 3.2 Write the registry and the router-walk guard in `tests/entry_point_invariants.rs`; red on a deliberately unregistered route
- [x] 3.3 Invariants: realm status, organization status, user status, client status, MFA policy, pre-token webhook policy. One table-driven test each
- [x] 3.4 Fix every entry point the tests find, red test first
- [x] 3.5 Add one `ci/mutations.toml` entry per invariant (verify each with `--only <id>`)

## 4. Mutation testing

- [x] 4.1 Nightly `cargo-mutants` workflow on `src/identity/`, `src/rbac/`, `src/protocol/http/`, sharded
  - `.github/workflows/mutants-nightly.yml`. Owner decision of 2026-11-09: the scope is the core high-risk code only (token issuance, sessions, the RBAC resolver, the admin API permission check), with a fixed list of integration binaries per module. The full three directories do not fit in one night (design decision 5).
- [x] 4.2 First run; write `ci/mutants-budget.toml` (design Open Question 3)
  - Run 42741969394, 2026-11-09 21:19 to 2026-11-10 02:25 EST. Budgets: token-issuance 238, sessions 77, rbac-resolver 131, permission-check 96 survivors. token-issuance has 8 shards (the longest of 6 shards took 5 h 06 min). Report: `reports/mutants-first-run-2026-11-10.md`.
- [x] 4.3 Budget check script with a self-test that proves it can fail
  - `scripts/check-mutants-budget.py`, self-test `scripts/tests/check-mutants-budget.test.sh`, budget file `ci/mutants-budget.toml` with no counts yet (a module with no count fails). Both run in the `ci.yml` filter job.
- [x] 4.4 Triage the survivors in the token-issuance and session code: a test, or an exclusion with a reason
  - Tests for the survivors in security checks (#816, #822), a fix for a session sweep that stopped after the first page (#815), the integration binaries that catch 3 or more survivors (#817), and unreachable code removed (#823). Run 42988291937 (2026-11-11): token-issuance 238 to 103, sessions 73 to 25 survivors. The remaining survivors, and those of rbac-resolver and permission-check, are in #824. One lib test was left out of the mutants run, because it measured time and could fail or pass at random on a mutant; it counts the work since #949 and is in the run again.

## 5. External pentest

- [x] 5.1 Rewrite `docs/security-audit/pentest-scope.md` from the router and `docs/STATUS.md`; a check fails on a named path that does not exist — done in `6aad2cc8` (#668), guard `scripts/check-pentest-scope.py`
- [ ] 5.2 Owner: choose the firm and the budget (design Open Question 2)
- [ ] 5.3 Engagement against a tagged build
- [ ] 5.4 Fix every Critical and High finding with a regression test; firm re-test
- [ ] 5.5 Record a decision for each Medium and Low finding

## 6. The claim

- [ ] 6.1 When every gate passes, update `README.md` and `docs/STATUS.md` with the claim and links to the evidence
- [ ] 6.2 CHANGELOG entries for the fixes in groups 1, 2 and 3
