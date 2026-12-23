## 1. Tests first (red)

- [x] 1.1 `tests/registration_mail.rs`: one click in the same browser, the password elsewhere, a new password, the count of wrong passwords, the same answer for every address.
- [x] 1.2 `src/identity/engine/tests/user_write_races/registration_mail.rs`: what a new password removes, a password that changes meanwhile, two browsers at once, a link ended meanwhile.

## 2. Implementation

- [x] 2.1 `engine/address_proof.rs`: the link, the proof and the activation in one conditional write.
- [x] 2.2 The page and the cookie at registration.
- [x] 2.3 Guide, and the page checked with `make ui-test-smoke` and `make ui-test-accessibility`.
