## ADDED Requirements

### Requirement: Realm names and audit retention in hearth.yaml
Hearth SHALL refuse a file that declares a realm with a reserved name, or with a name in `security.reserved_slugs`, and SHALL name the realm. It SHALL refuse an `audit.retention_days` above 36500.

#### Scenario: A reserved realm name
- **WHEN** `hearth.yaml` declares a realm named `login`
- **THEN** `hearth config validate` and the start refuse the file, and nothing is written

#### Scenario: A retention above 100 years
- **WHEN** `hearth.yaml` sets `audit.retention_days: 36501`
- **THEN** `hearth config validate` refuses the file and names the limit
