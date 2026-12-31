## 1. Tests first (red)

- [x] 1.1 `src/identity/engine/tests/user_write_races.rs`: refused and failed email changes; a disable, a deletion, a registration and an import at the moment of another request's read.

## 2. Implementation

- [x] 2.1 `src/identity/engine/user_write.rs`: `modify_user` and `remove_user` on `StorageEngine::write_batch_if`.
- [x] 2.2 User create, single and bulk import, email verification and email-change confirmation use the conditional write.
