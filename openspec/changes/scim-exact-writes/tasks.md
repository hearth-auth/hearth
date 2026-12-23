## 1. Tests first (red)

- [x] 1.1 `tests/scim_exact.rs`: the requests a directory sends, over HTTP with a provisioning token.
- [x] 1.2 `src/identity/engine/tests/scim_write_races.rs`: a second write at the moment of a SCIM write's read.

## 2. Implementation

- [x] 2.1 Engine: SCIM create and update of users and organizations, and organization membership writes, on `StorageEngine::write_batch_if`.
- [x] 2.2 `src/protocol/scim/`: PATCH reads into a list of named changes; the handlers write them with one engine call.
- [x] 2.3 `docs/guides/scim-provisioning.md` and `docs/guides/error-codes.md`.
