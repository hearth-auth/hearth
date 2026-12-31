## 1. The sign-in page and mailed links

- [x] 1.1 Test first: every rendering of the sign-in page shows the methods of the realm; the login hint; a full realm; an expired second step (`tests/web_ui_sign_in_ways.rs`).
- [x] 1.2 Test first: a mailed link returns to the application, leads to no other site, and stops with its method (`tests/web_ui_sign_in_ways.rs`, `tests/magic_link_realm_path.rs`).
- [x] 1.3 Test first: an invitation and the administrator's mail in a realm without passwords; a used reset link (`tests/web_ui_sign_in_ways.rs`).
- [x] 1.4 Test first: the choice between an authenticator app and a passkey, at sign-in and at the first set-up (`tests/web_ui_sign_in_ways.rs`).
- [x] 1.5 The script of the sign-in page ends the waiting passkey request before the button starts one.
- [x] 1.6 `return_to` in the four SDKs.

## 2. Account pages and required actions

- [x] 2.1 Test first: the account page follows `mfa_methods`, recovery codes, the product name, the start page, a sign-out that fails (`tests/web_ui_account_pages.rs`).
- [x] 2.2 Test first: attestation with a certificate (`src/identity/webauthn/tests/attestation.rs`).
- [x] 2.3 Test first: spent e-mail codes, the verification link in another browser, and the refused current password (`tests/required_action_browser.rs`).

## 3. Registration, mail and branding

- [x] 3.1 Test first: registration without a password, with a required attribute, and after a mail that was not sent; the lifetime in mails; the colors of the session's realm (`tests/web_ui_registration_rules.rs`).
- [x] 3.2 Test first: the check of own mail templates and of a registration that cannot succeed (`tests/config_check_mail_and_registration.rs`).
- [x] 3.3 Test first: the hourly limit of registrations (`tests/self_registration.rs`), an invitation after a deletion (`tests/invitations.rs`).
- [x] 3.4 Test first: a missing pepper (`tests/unknown_pepper.rs`).
- [x] 3.5 Test first: the page policy with a remote logo (`tests/web_ui_themes.rs`).

## 4. Provider sign-in

- [x] 4.1 Test first: a failed sign-in keeps the application, a mistyped password on the confirm page, a demanded new sign-in, `auth_time`, a made-up address (`tests/web_ui_provider_sign_in.rs`).
- [x] 4.2 The answer to a browser and to a program at the SAML addresses (`tests/web_ui_provider_sign_in.rs`, `tests/saml_web_hardening.rs`).

## 5. Console and audit

- [x] 5.1 Test first: the abuse page, the claims page and the audit filters (`tests/web_ui_console_pages.rs`).
- [x] 5.2 Test first: `agent_id` and `tool` at `GET /admin/audit` (`tests/rest_audit_admin.rs`).
- [x] 5.3 Test first: the preview of permissions matches the issued token (`tests/admin_effective_permissions.rs`).
