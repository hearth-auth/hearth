## 1. Rules

- [x] 1.1 Test first: no answer of `/admin/webhooks` holds the secret (`tests/openapi_contract.rs`).
- [x] 1.2 Test first: the account page offers to sign out other devices after a new factor, and only if there are any (`tests/web_ui_account_pages.rs`).
- [x] 1.3 Test first: an administrator turns off e-mail codes for one user, and the next sign-in asks neither for a code nor for a new set-up (`tests/second_factor_combinations.rs`).
- [x] 1.4 A backup keeps the switch, and an older user record is read (`tests/backup.rs`, `src/identity/types/user.rs`).
- [x] 1.5 Test first: a password change refuses the current password (`tests/credentials.rs`).
- [x] 1.6 Test first: a password change writes one event that names the user (`tests/web_ui_account_pages.rs`).

## 2. Documentation

- [x] 2.1 OpenAPI file and generated admin clients.
- [x] 2.2 Guides on webhooks, required actions, hardening and upgrading, changelog.
