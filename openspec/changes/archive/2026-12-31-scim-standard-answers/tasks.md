## 1. Tests first (red)

- [x] 1.1 `tests/scim_exact.rs`: a leaver whose profile changed too, filters on members, filters that cannot be answered, lists and errors in the form of the standard, audit events.

## 2. Implementation

- [x] 2.1 `src/protocol/scim/`: ignored attributes in PATCH, one list of filter attributes per resource, ListResponse for discovery, SCIM errors for unknown addresses and methods.
- [x] 2.2 `src/identity/engine/`: SCIM writes carry the actor into the audit events; member events name the organization.
- [x] 2.3 `docs/guides/scim-provisioning.md`, `docs/api/openapi.supplement.yaml` and `examples/scim-provisioning`.
