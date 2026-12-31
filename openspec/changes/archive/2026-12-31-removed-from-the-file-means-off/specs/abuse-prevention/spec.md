## MODIFIED Requirements

### Requirement: A-25 Audit auto-retention and row backstop
The daily audit pruner SHALL delete events older than the realm's `retention_days`, and SHALL then, when the realm holds more events than its row limit, delete the oldest events over the limit. The pruner SHALL log at `info` the realm, the number deleted and the limit when it trims rows. The settings SHALL come from `hearth.yaml`: `realms.<name>.audit.retention_days`, `security.system_realm_audit_retention_days` for the system realm, and `realms.<name>.quotas.max_audit_rows` as the row limit. `retention_days = 0` SHALL disable time-based pruning, and a realm without `max_audit_rows` SHALL have no row backstop; both MAY be active together. Pruning breaks the hash chain for the removed window, so integrity verification SHOULD be run only against the retained window after a prune.

#### Scenario: An event storm overruns the backstop
- **WHEN** a realm with `max_audit_rows: 500000` holds 600 000 audit events at the daily prune
- **THEN** the oldest 100 000 events are deleted

#### Scenario: The backstop is off
- **WHEN** the realm sets no `max_audit_rows`
- **THEN** no row-count pruning happens
