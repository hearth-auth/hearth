## 1. Realm policy

- [x] 1.1 Test first: realm config tests that `passkey_prompt` defaults to `every_login` and `passkey_prompt_interval_days` to `7`; that `hearth.yaml` with `passkey_prompt_interval_days: 0` is refused at startup.
- [x] 1.2 Add both fields to the realm type, the `hearth.yaml` server and realm configuration, and the settings page of the admin console.
- [x] 1.3 Test first: a test that the settings page of the admin console offers both fields, and that the admin console's sign-in follows the server-wide value.

## 2. Prompt decision

- [x] 2.1 Test first: unit tests for the decision function, one per condition in "A passkey prompt follows a sign-in without a passkey": policy `off`; `allowed_auth_methods` without `passkey`; `webauthn_required: true`; sign-in by passkey; account with a passkey; `interval` inside and after the window. An integration test for `prompt=none`.
- [x] 2.2 Implement the decision function in the identity layer (it reads realm settings, the account's passkeys and the "Not now" timestamp; no protocol types).
- [x] 2.3 Test first: a storage test that "Not now" under `interval` writes the account timestamp, and that "Not now" under `every_login` writes nothing. Then implement the timestamp write.

## 3. Pipeline step and page

- [x] 3.1 Test first: integration tests through `TestHarness` for "A password user without a passkey" (the authorization code is issued only after the prompt) and "Required actions come first" (`UPDATE_PASSWORD` runs before the prompt).
- [x] 3.2 Add the prompt step to the hosted sign-in pipeline after required actions and before the authorization code or the `return_to` redirect, for realm sign-in and admin console sign-in.
- [x] 3.3 Read `docs/dev/THEME.md`. Then create the prompt template under `templates/ui/`: one `btn-ember` ("Create a passkey"), a secondary "Not now", the WebAuthn-support check that swaps in "Continue", and no light-mode styles. Rebuild `app.css`.
- [x] 3.4 Test first: handler tests for "The user dismisses the prompt" (one action continues the sign-in), "The user cancels the ceremony" (the prompt shows again) and "A browser without passkey support" ("Continue" records no "Not now").

## 4. Enrolment ticket

- [x] 4.1 Test first: integration tests for every scenario of "Enrolment from the prompt needs no second step-up proof": enrolment with the ticket; reuse; expiry at 300 s (injected clock); another session's ticket; a ticket offered for passkey removal gets `403 step_up_required`.
- [x] 4.2 Implement ticket creation in the prompt step (256-bit random, bound to the session, 300 s, single-use) and its acceptance in the account page's passkey registration handlers only.
- [x] 4.3 Test first: a test that the ticket appears in the prompt page body and in no `Set-Cookie` header.

## 5. Metrics

- [x] 5.1 Test first: a metrics test for "A dismissal is counted", plus `enrolled` and `unsupported`, and that the counter carries only the `outcome` label.
- [x] 5.2 Implement `hearth_passkey_prompt_total{outcome}`.

## 6. UI verification and documentation

- [x] 6.1 Add a browser test of the prompt page, with an accessibility check (`tests/ui/flows/`): a password sign-in for a user without a passkey reaches the page; "Not now" reaches the next page. Run it, `make ui-test-smoke` and `make ui-test-accessibility`.
- [x] 6.2 Update `docs/guides/configuration-reference.md` (realm fields, the metric) and the passkey guide (the prompt, the policy values, the enrolment ticket).
- [x] 6.3 Write the changelog entry (Added): the passkey prompt, the realm policy fields, the metric.
- [x] 6.4 Record the owner's default policy in `design.md`.
- [ ] 6.5 Run `make check` and `make test-detached`.
