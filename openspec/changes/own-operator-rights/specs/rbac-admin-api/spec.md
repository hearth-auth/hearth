## ADDED Requirements

### Requirement: An operator keeps their own admin rights
An operator is a user of the system realm who holds `hearth.admin`. A request that would delete the caller's own operator account, give it a status other than active, or take away what gives the caller `hearth.admin` in the system realm SHALL be refused, and nothing SHALL be written. This holds for each way to hold the permission: a role, a parent of a role, a group, a nested group, and a direct permission. A bulk request that names the caller SHALL be refused as a whole. For the account, the admin API SHALL answer `409` with `own_account`, and SCIM SHALL answer `409`. The admin API SHALL answer `403` with `system_realm_protected` to every change to a role, group, membership, assignment or direct permission in the system realm, whoever sends it. The console SHALL show that another administrator has to make the change. A change that leaves the caller `hearth.admin` in another way SHALL be accepted.

#### Scenario: The only operator deletes the own account
- **WHEN** an operator sends `DELETE /admin/users/{id}` with their own id in the system realm
- **THEN** the response is `409` with `own_account`, and the account stays

#### Scenario: SCIM
- **WHEN** an operator sends SCIM `DELETE` for their own account, or `PUT` or `PATCH` with `active` false
- **THEN** the response is `409`, and the account stays active

#### Scenario: The rights come from a group
- **WHEN** an operator who holds `hearth.admin` only through a group deletes that group in the console
- **THEN** the console refuses the change and the group stays

#### Scenario: Another operator
- **WHEN** an operator deletes the account of another operator
- **THEN** the account is deleted

### Requirement: The token limits do not end console access
The console SHALL decide who holds `hearth.admin` without the limits on the number of permissions, roles and groups in a token: a console session carries no token. Access tokens keep these limits.

#### Scenario: An operator in 51 groups
- **WHEN** an operator who holds `hearth.admin` is in 51 groups
- **THEN** the console stays open to them, and they can leave a group there
- **AND** they get no access token until then

### Requirement: The console shows who holds `hearth.admin`
The table of administrators of a realm SHALL list every user who holds `hearth.admin` in the realm, whether through a role, a group or a direct permission. When an administrator revokes the admin role of a user who also gets `hearth.admin` from another role, a group or a direct permission, the console SHALL change nothing, SHALL write no audit event for a revoked role, and SHALL name each of these sources.

#### Scenario: Rights from a group
- **WHEN** an operator revokes the admin role of a user who is also in the group `admins` that holds `realm.admin`
- **THEN** nothing is changed, and the console says that the rights also come from the group `admins`

#### Scenario: The role is the only source
- **WHEN** an operator revokes the admin role of a user who holds `hearth.admin` only through that role
- **THEN** the role is removed and an audit event records it
