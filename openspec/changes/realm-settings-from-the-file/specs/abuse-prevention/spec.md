## ADDED Requirements

### Requirement: Realm names in hearth.yaml
Hearth SHALL refuse a file that declares a realm with a reserved name, or with a name in `security.reserved_slugs`, and SHALL name the realm.

#### Scenario: A reserved realm name
- **WHEN** `hearth.yaml` declares a realm named `login`
- **THEN** `hearth config validate` and the start refuse the file, and nothing is written

## MODIFIED Requirements

### Requirement: A-5 Reserved slugs and post-delete cooldown
The server SHALL reject a realm name or an organization slug that matches an entry of `security.reserved_slugs`, and SHALL reject an organization slug that was deleted within the cooldown window with `HEARTH_SLUG_IN_COOLDOWN`. A realm of `hearth.yaml` whose name is in the cooldown SHALL be skipped with a log entry (see `rbac-admin-api`). The cooldown SHALL be 30 days (`security.slug_cooldown_days`, default `30`). Built-in URL-routing keywords SHALL always be reserved, whatever the list says. Expired cooldown entries SHALL be cleaned up automatically, with no operator action. The check SHALL fail closed: a match is always rejected.

#### Scenario: A reserved slug is requested
- **WHEN** an operator creates an organization with a slug listed in `security.reserved_slugs`
- **THEN** the create is rejected with `HEARTH_RESERVED_SLUG`

#### Scenario: A just-deleted slug is re-registered
- **WHEN** an organization is deleted and an organization with the same slug is created immediately after
- **THEN** the create is rejected with `HEARTH_SLUG_IN_COOLDOWN`
