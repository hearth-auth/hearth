## MODIFIED Requirements

### Requirement: Application pages show and edit trust level and declared scopes
The application detail page SHALL show the client's `trust_level` and `declared_scopes`. The application edit page SHALL let an admin change the `trust_level` (`first_party` or `third_party`) and the `declared_scopes` (a space-separated list). This holds for an application that `hearth.yaml` does not declare; for a declared one, the console SHALL refuse the change with a message that names `hearth.yaml`, and SHALL change nothing.

#### Scenario: Making a client third-party
- **WHEN** an admin sets `trust_level` to `third_party` on the edit page of an application that `hearth.yaml` does not declare, and saves
- **THEN** the detail page shows the client as third-party
