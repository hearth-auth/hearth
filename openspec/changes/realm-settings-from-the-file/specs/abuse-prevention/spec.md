## ADDED Requirements

### Requirement: Realm names in hearth.yaml
Hearth SHALL refuse a file that declares a realm with a reserved name, or with a name in `security.reserved_slugs`, and SHALL name the realm.

#### Scenario: A reserved realm name
- **WHEN** `hearth.yaml` declares a realm named `login`
- **THEN** `hearth config validate` and the start refuse the file, and nothing is written
