## ADDED Requirements

### Requirement: Only operators see the console and server-wide data
An operator is an account of the system realm that holds `hearth.admin`. Every page SHALL show the console's menu to operators only. The dashboard SHALL show totals over all realms, configuration warnings and dropped realms to operators only.

#### Scenario: An administrator of an ordinary realm
- **WHEN** a user who holds `hearth.admin` in realm `acme` opens the dashboard
- **THEN** the page shows no link into `/ui/admin`, no total, no configuration warning and no dropped realm

#### Scenario: An operator
- **WHEN** a system-realm user who holds `hearth.admin` opens the dashboard
- **THEN** the page shows the console's menu, the totals, the configuration warnings and the dropped realms
