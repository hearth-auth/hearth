## 1. Set-up at sign-in and for an application

- [x] 1.1 Test first: a password alone leads to the mailed code before an authenticator app or a passkey, and no request skips it (`tests/first_factor_mailed_code.rs`).
- [x] 1.2 Test first: who is not asked: a mailed link, a provider, a mailed code earlier in the sign-in, no delivered mail, a made-up address (`tests/first_factor_mailed_code.rs`).
- [x] 1.3 Test first: one mail is enough when the sign-in also sets up e-mail codes or verifies the address (`tests/first_factor_mailed_code.rs`).
- [x] 1.4 Wrong codes count for the lock of the second factor.
- [x] 1.5 Test first: a realm that does not offer e-mail codes as a second factor still confirms the address (`tests/first_factor_mailed_code.rs`, `tests/email_otp.rs`).

## 2. Account pages and API

- [x] 2.1 Test first: the account pages ask once in a session, and the session keeps its age (`tests/first_factor_mailed_code.rs`).
- [x] 2.2 Test first: `POST /webauthn/register/begin` (`tests/first_factor_mailed_code.rs`).

## 3. Documentation

- [x] 3.1 Configuration reference, disaster recovery, migration guides, troubleshooting, API reference, changelog.
