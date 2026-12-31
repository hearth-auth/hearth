## 1. Server

- [x] 1.1 Accept a bound token under the `DPoP` scheme only, and an unbound one under `Bearer` only.
- [x] 1.2 Require a proof for token exchange when the client requires DPoP.
- [x] 1.3 Bind an unbound public grant to the first proof at refresh.
- [x] 1.4 Answer `cnf` and the token type in introspection.
- [x] 1.5 Tie an authorization code to `dpop_jkt`.
- [x] 1.6 Refuse a bound token without a proof when its validation fails for another reason.

- [x] Compare the requirements with the code again before the archive: the check of 2026-12-31 left a point open
