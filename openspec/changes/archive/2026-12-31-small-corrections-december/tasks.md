## 1. Corrections, each with a test first

- [x] 1.1 CAPTCHA challenge: `src/abuse/challenge.rs`, `tests/abuse_captcha.rs`.
- [x] 1.2 Bounded counters: `src/identity/engine/tests/login_rate_limit.rs`.
- [x] 1.3 Export quota: `tests/backup_http.rs`.
- [x] 1.4 Repeats of a logout notice: `src/identity/backchannel_logout.rs`.
- [x] 1.5 Refusals at code issuance: `tests/authorize_gate_parity.rs`.
- [x] 1.6 Mapped user ID: `tests/provider_answers.rs`, `tests/web_ui_federation.rs`, `tests/saml_web_hardening.rs`.
- [x] 1.7 Password link off the request path: `src/identity/email/outbound.rs`.
- [x] 1.8 Action added during the flow: `tests/password_and_required_action_flows.rs`.
- [x] 1.9 Replaced session after a posted answer: `tests/saml_web_hardening.rs`, `tests/web_ui_federation.rs`.
- [x] 1.10 Way back from a locked account: `tests/web_ui_federation.rs`.
- [x] 1.11 Guides: `docs/guides/federation.md`, `docs/guides/auditing.md`, `docs/guides/upgrading.md`, `docs/guides/configuration-reference.md`, `docs/guides/backup.md`, `docs/guides/admin-api.md`.
