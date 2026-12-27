## 1. Keep and write

- [x] 1.1 `tests/owed_audit_events.rs` and `tests/cluster_owed_audit.rs`: a lost leader, a lost answer, an event that never arrived, a restart, a snapshot, a deleted realm, a refused change, webhooks, the limit. Red without the change.
- [x] 1.2 `append_after_change`, the kept rows and `pay_owed`; the event ID from the node that made the change.
- [x] 1.3 Recorders that run before their change, or take it back, do not keep the event.
- [x] 1.4 The task of the server; a test that a started server writes what it still keeps.
- [x] 1.5 Snapshots leave the kept events out, and an install leaves them in place.
- [x] 1.6 A late event waits until its first write can no longer land.
- [x] 1.7 A change is done and recorded in full when an event fails, and a recorder runs after its change.

## 2. Close-out

- [x] 2.1 `docs/dev/CONSISTENCY.md`, `docs/guides/clustering.md`, `docs/guides/auditing.md`, `CHANGELOG.md`.
- [x] 2.2 The fault tests of the cluster: `make jepsen TEST=audit-events`, no acknowledged change without its event and none with two. Red without the change.
