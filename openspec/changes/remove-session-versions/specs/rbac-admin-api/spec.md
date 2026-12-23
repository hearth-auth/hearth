## MODIFIED Requirements

### Requirement: Seed permissions
Every fresh realm SHALL have these permissions registered:

| Permission | Meaning |
|------------|---------|
| `hearth.admin` | Realm-level admin authority. Reserved; granted only through seed roles. |
| `hearth.users.admin` | Manage users, credentials, sessions and consents; sub-admin delegation for user management. |
| `hearth.clients.admin` | Manage OAuth clients and application registrations; sub-admin delegation for application management. |
| `hearth.realm.admin` | Manage realm settings, roles, groups, webhooks and audit logs; sub-admin delegation for realm configuration. |
| `hearth.agents.admin` | Manage agent identities, API keys and credential lifecycle. |
| `hearth.export` | Export and restore realm data; required in addition to an admin permission on every data-export and backup-restore endpoint. |
| `realm.read`, `realm.write`, `realm.admin` | Realm configuration read and write. |
| `org.read`, `org.write`, `org.admin`, `org.billing` | Organization-scoped administration. |
| `user.read`, `user.write`, `user.impersonate` | User administration. |

Operators extend this set through config or the admin API.

#### Scenario: A new realm's permission registry
- **WHEN** a realm is created
- **THEN** each permission in the table is registered in it

### Requirement: Seed roles
On realm creation Hearth SHALL write these roles:

| Role | Own permissions | Parent | Effective permissions | Notes |
|------|-----------------|--------|-----------------------|-------|
| `realm.admin` | every seed permission: `hearth.admin`, `hearth.users.admin`, `hearth.clients.admin`, `hearth.realm.admin`, `hearth.agents.admin`, `hearth.export`, `realm.read`, `realm.write`, `realm.admin`, `org.read`, `org.write`, `org.admin`, `org.billing`, `user.read`, `user.write`, `user.impersonate` | — | the same | Full realm admin. Realm-scoped. |
| `realm.member` | none | — | none | Application-customizable. Hearth never assigns it automatically. Realm-scoped. |
| `hearth.users.admin` | `hearth.users.admin` | — | the same | Sub-admin for users, credentials, sessions and consents. Realm-scoped. |
| `hearth.clients.admin` | `hearth.clients.admin` | — | the same | Sub-admin for OAuth clients and application registrations. Realm-scoped. |
| `hearth.realm.admin` | `hearth.realm.admin` | — | the same | Sub-admin for realm settings, roles, groups, webhooks and audit logs. Realm-scoped. |
| `hearth.agents.admin` | `hearth.agents.admin` | — | the same | Sub-admin for agent identities and credentials. Realm-scoped. |
| `org.member` | `org.read` | — | `org.read` | Organization-scoped: one organization per assignment. |
| `org.admin` | `org.write`, `org.admin` | `org.member` | `org.read`, `org.write`, `org.admin` | Organization-scoped: one organization per assignment. |
| `org.owner` | `org.billing` | `org.admin` | `org.read`, `org.write`, `org.admin`, `org.billing` | Organization-scoped: one organization per assignment. |

The parent links SHALL be explicit in the seed data, so operators can see the full chain. Seeding SHALL be idempotent: re-running it on a realm that already holds seed state adds nothing and changes nothing, except that it restores a seed role's assignment scope (realm or organization) when that has drifted. Operators assign one of the `hearth.*.admin` roles instead of `realm.admin` to limit a service account or an operator to the endpoints it needs.

#### Scenario: Seeding twice
- **WHEN** the seed runs again on a realm that already has its seed roles
- **THEN** no role, permission or scope is duplicated or changed

#### Scenario: The organization role chain
- **WHEN** a user is assigned `org.owner` in an organization
- **THEN** the user resolves `org.read`, `org.write`, `org.admin` and `org.billing` in that organization
