## MODIFIED Requirements

### Requirement: Seed permissions
Every fresh realm SHALL have these permissions registered:

| Permission | Meaning |
|------------|---------|
| `hearth.admin` | Realm-level admin authority. Reserved; granted only through seed roles. |
| `hearth.users.admin` | Manage users, credentials, sessions and consents; sub-admin delegation for user management. |
| `hearth.clients.admin` | Manage OAuth clients and application registrations; sub-admin delegation for application management. |
| `hearth.realm.admin` | Manage realm settings, roles, groups, webhooks and audit logs; sub-admin delegation for realm configuration. |
| `hearth.agents.admin` | Manage agents, their logins and their lifecycle. |
| `hearth.export` | Export and restore realm data; required in addition to an admin permission on every data-export and backup-restore endpoint. |
| `hearth.sv_feed` | Subscribe to the session-version delta feed. |
| `realm.read`, `realm.write`, `realm.admin` | Realm configuration read and write. |
| `org.read`, `org.write`, `org.admin`, `org.billing` | Organization-scoped administration. |
| `user.read`, `user.write`, `user.impersonate` | User administration. |

Operators extend this set through config or the admin API.

#### Scenario: A new realm's permission registry
- **WHEN** a realm is created
- **THEN** each permission in the table is registered in it
