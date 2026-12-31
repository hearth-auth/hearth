# rbac-model Specification

## Purpose
Claims-based RBAC: roles, groups, permissions, the resolution algorithm, and the tenancy invariants of authorization. Permissions are resolved at token issuance and embedded in the token; authorization is not on the hot path.
## Requirements
### Requirement: Authorization is claims-based RBAC resolved at token issue
Hearth SHALL grant a user permissions only through roles: roles assigned to the user directly, and roles assigned to groups the user belongs to. Hearth SHALL resolve the effective permission set when it issues an access token and SHALL embed that set in the token as a claim. Clients read permissions from the token without a call to Hearth. Servers verify the token and authorize against the same claim.

#### Scenario: A role assigned to a user reaches the token
- **WHEN** an admin creates a role with `docs.edit`, assigns it to a user, and the user obtains an access token
- **THEN** the token's `permissions` claim contains `docs.edit`

#### Scenario: A role assigned to a group reaches its members
- **WHEN** a user is added to a group and a role is assigned to that group
- **THEN** resolution for that user includes the role's permissions

### Requirement: Resource-specific authorization stays in the application
Hearth SHALL answer only which roles, groups and permissions a user has. Hearth SHALL NOT decide whether a user may act on one specific resource given that resource's state. Ownership checks, quota enforcement and business rules belong to the application, which uses Hearth claims as one input.

#### Scenario: An application checks ownership of a document
- **WHEN** an application must decide whether Alice may edit one particular document
- **THEN** Hearth supplies Alice's claims, and the application makes the decision with its own data

### Requirement: No relationship-based or policy-engine authorization
Hearth SHALL NOT provide graph-structured ACLs, delegated sharing, or per-object grants. Hearth SHALL NOT ship a policy engine (Cedar, Rego, Polar). Applications MAY layer a policy engine on top of the claims. Teams that need relationship-based authorization pair Hearth with a dedicated service such as SpiceDB, OpenFGA or Cerbos.

#### Scenario: A per-object grant is needed
- **WHEN** an operator looks for a way to share one object with one user
- **THEN** Hearth offers no per-object grant, and the claims remain realm- or organization-wide

### Requirement: Permission changes take effect on the next token issue
A change to roles, groups or assignments SHALL reach a token at the next access-token issue or refresh. Hearth SHALL NOT push permission changes to connected clients in real time. Hearth's own admin access is stricter: it SHALL end at the next request after the permission is gone (`rbac-admin-api`). Session revocation is the emergency mechanism for everything else: Hearth's own token validation SHALL refuse every token of a revoked session at once. A resource server that verifies an `embedded` token locally keeps accepting it until it expires. Operators choose the access-token TTL per security posture.

#### Scenario: A role is revoked
- **WHEN** an admin removes a role from a user who holds an unexpired access token
- **THEN** the existing token still carries the old permissions
- **AND** the next token issued for that user does not carry them

#### Scenario: An admin role is revoked
- **WHEN** an admin removes an admin role from a user who holds an unexpired access token
- **THEN** Hearth's admin API refuses that token from the next request on

#### Scenario: A session is revoked
- **WHEN** an admin revokes a session while one of its access tokens is unexpired
- **THEN** Hearth refuses that token at its own endpoints from then on

### Requirement: Every RBAC entity belongs to exactly one realm
Every user, organization, group, role, role assignment and group membership SHALL live in exactly one realm. A permission is not a stored entity: it is a validated string, scoped to the realm through the token's `tid`. A role assignment binds a user or a group to a role, with a realm-level or organization-level scope. An organization is a B2B grouping inside a realm, with `owner`, `admin` and `member` membership shortcuts for role assignment.

#### Scenario: A role is looked up from another realm
- **WHEN** a role is created in realm A and looked up by ID in realm B
- **THEN** the lookup finds nothing

### Requirement: Roles compose through parent roles
A role MAY include one or more parent roles. A role's effective permission set SHALL be the union of its own permissions and the effective permission sets of its parents. Hearth SHALL reject a parent chain that forms a cycle with a `CycleDetected` error. A parent chain SHALL be at most 10 hops deep; a write that makes a deeper chain SHALL be rejected with a `DepthExceeded` error. The write SHALL count the longest way through the changed role, the roles above it and the roles below it, through the API and from `hearth.yaml` alike. A role in an existing chain that is already deeper MAY change its parents when the way above it does not get longer. A parent named more than once SHALL be stored once. Duplicate permissions reached through several parents SHALL appear once.

#### Scenario: Transitive composition
- **WHEN** role `A` has parent `B` and `B` has parent `C`, and a user holds `A`
- **THEN** the user's permissions include every permission of `A`, `B` and `C`

#### Scenario: Multiple parents
- **WHEN** a role has two parents that both grant `docs.view`
- **THEN** the resolved set holds the union of both parents' permissions, with `docs.view` once

#### Scenario: Role cycle
- **WHEN** an admin makes `B` a parent of `A` while `A` is already a parent of `B`
- **THEN** the write is rejected with `CycleDetected`

#### Scenario: Role chain too deep
- **WHEN** a parent chain 11 roles deep is resolved
- **THEN** the operation fails with `DepthExceeded`

#### Scenario: A write would make a chain too deep
- **WHEN** an admin gives a role a parent, and the longest chain through that role would then be more than 10 hops deep
- **THEN** the write is rejected with `DepthExceeded`, and every holder's permissions still resolve

#### Scenario: A file role would make a chain too deep
- **WHEN** a reload of `hearth.yaml` gives a role a parent that would make such a chain with roles created through the API
- **THEN** that role keeps its earlier definition, and the log names the role and the reason

#### Scenario: An old chain that is too deep
- **WHEN** an admin replaces a parent in an existing chain of 15 roles with a parent that has a shorter chain above it
- **THEN** the write is accepted

### Requirement: Groups nest and resolve transitively
A group MAY contain users, other groups, or both. Membership SHALL resolve transitively: when user U is a member of group A and group A is a member of group B, U is a member of B for resolution. Hearth SHALL detect group cycles and reject them with a `CycleDetected` error. Group nesting SHALL be at most 10 hops deep. A write that nests a group SHALL count the longest way through both groups, and resolution SHALL count the shortest, so every nesting that a write accepts resolves. A user SHALL belong transitively to at most 1000 groups. Exceeding the depth or the breadth bound SHALL fail with the corresponding error (`DepthExceeded` or `BreadthExceeded`).

#### Scenario: Three-level nesting
- **WHEN** a user is in `G1`, `G1` is in `G2`, and `G2` is in `G3`
- **THEN** resolution counts the user as a member of `G1`, `G2` and `G3`

#### Scenario: Group cycle
- **WHEN** `G1` is a member of `G2` and an admin adds `G2` as a member of `G1`
- **THEN** the operation fails with `CycleDetected`

#### Scenario: Group bounds exceeded
- **WHEN** a user's group graph is more than 10 levels deep, or reaches more than 1000 groups
- **THEN** resolution fails with the corresponding error

#### Scenario: Nesting would be too deep
- **WHEN** an admin nests a group so that the longest way through both groups would be more than 10 levels deep
- **THEN** the write is rejected with `DepthExceeded`

### Requirement: Permission strings are flat
A permission SHALL be an atomic string. The dotted notation is a readability convention, not a hierarchy: Hearth SHALL NOT grant one permission because another permission is a prefix of it. Each fully qualified name is an independent permission, at any nesting depth. Related permissions are grouped through roles or scope bundles, not through the name hierarchy.

#### Scenario: A shorter name grants nothing deeper
- **WHEN** a user holds `docs.edit` and `docs.read`
- **THEN** the user does not hold `docs.edit.comments` or `docs.versions.read`

### Requirement: Permission string grammar
Every permission SHALL match `^[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+)+$` and be at most 128 characters long. A permission MUST contain at least one dot, so it has two or more non-empty segments. A segment may contain alphanumerics, underscore and hyphen. A permission MUST NOT contain `:` (reserved for scope bundles), whitespace, or the URL-reserved characters `/ ? # % & =`. Single-word names such as `admin` or `editor` SHALL be rejected. By convention, `system.*` names legitimately global permissions, `realm.*` realm administration, `org.*` organization-scoped permissions, and everything else is application-defined.

#### Scenario: A valid permission
- **WHEN** a role is created with `docs.read`
- **THEN** the permission is accepted

#### Scenario: Invalid permissions
- **WHEN** a role is created with `docs`, `docs:read`, `docs read`, `docs/read`, an empty string, or a 129-character string
- **THEN** each is rejected as an invalid permission

### Requirement: The `hearth.*` namespace is reserved
Permissions under `hearth.*` SHALL be grantable only by Hearth itself or by the roles seeded at realm bootstrap. An operator-defined role MUST NOT include a `hearth.*` permission; Hearth SHALL refuse such a role at creation and at update.

#### Scenario: An operator role claims a reserved permission
- **WHEN** an admin creates a role that lists `hearth.admin`
- **THEN** the API rejects the request with a reserved-namespace error

#### Scenario: Reserved permissions are not granted directly
- **WHEN** a caller holding `hearth.admin` sends `POST /admin/users/{id}/permissions` with `{"permission": "hearth.admin"}`
- **THEN** the request is refused with a reserved-namespace error
- **AND** the user holds no direct grant of `hearth.admin`

### Requirement: Assignments are realm-scoped or organization-scoped
Every role assignment SHALL carry a scope. A realm-scoped assignment SHALL apply whenever the user acts in the realm: its permissions appear in every access token for that user in that realm. An organization-scoped assignment SHALL apply only in that organization's context: its permissions appear only when the token is issued with an `oid` equal to the assignment's organization.

#### Scenario: A token without organization context
- **WHEN** a user holds an organization-scoped assignment and receives a token with no `oid`
- **THEN** the token carries none of that assignment's permissions

#### Scenario: A token in the matching organization
- **WHEN** the same user receives a token whose `oid` names the assignment's organization
- **THEN** the token carries that assignment's permissions

### Requirement: The resolution algorithm
Given a user, a realm, an optional organization and an optional requested OAuth scope, Hearth SHALL resolve the effective permission set as follows:

1. Collect the user's transitive groups by a cycle-detected breadth-first walk, bounded at depth 10 and breadth 1000.
2. Collect the role assignments of the user and of each of those groups. Keep every realm-scoped assignment. Keep an organization-scoped assignment only when its organization equals the requested organization.
3. Expand role composition by a depth-first walk with a visited set, bounded at depth 10.
4. Take the union of the permissions of every reached role.
5. When a scope is requested, intersect the union with the permissions the scope admits.

Cycle detection SHALL track visited groups and visited roles separately. Exceeding any bound SHALL return a structured error that names the entity and the limit.

#### Scenario: Worked example
- **WHEN** in realm `acme`, `leads` is a member of `engineers`, `alice` is a direct member of `leads`, role `docs.editor` grants `{docs.view, docs.edit}`, role `docs.admin` has parent `docs.editor` and grants `{docs.delete}`, and the realm-scoped assignments are `engineers → docs.editor` and `leads → docs.admin`
- **THEN** alice's groups resolve to `{leads, engineers}`, her roles to `{docs.admin, docs.editor}`
- **AND** with no requested scope her permissions are `{docs.view, docs.edit, docs.delete}`

#### Scenario: A requested scope narrows the set
- **WHEN** a user holds `org.read` and `docs.view`, and permissions are resolved with the seeded scope `org`
- **THEN** the resolved set is `{org.read}`

### Requirement: Token-size bounds
Hearth SHALL enforce these bounds when it issues a token:

| Bound | Value |
|-------|-------|
| Permissions per token | 100 |
| Role names per token | 50 |
| Group names per token | 50 |
| Serialized JWT claim bytes (`roles + groups + permissions`) | 8 KiB |
| Permission string length | 128 chars |

The tightest bound wins. Exceeding any bound at token-issue time SHALL fail issuance with a structured error that names the violating bound, its limit and the actual value. No oversize token SHALL be issued.

#### Scenario: Too many permissions
- **WHEN** a user's role assignments resolve to 127 permissions and a token is requested
- **THEN** issuance fails with an error that names `access_token_permissions_per_token`, the limit 100 and the actual value 127
- **AND** no token is issued

### Requirement: The resolved set lists each name once
The resolved set SHALL list each role name once, each group slug once, and each permission once, with permissions in sorted order.

#### Scenario: A permission reached twice
- **WHEN** two of a user's roles both grant `docs.view`
- **THEN** the resolved `permissions` list `docs.view` once

### Requirement: Resolution never crosses realms
Every RBAC operation SHALL require a realm. All RBAC state SHALL be stored under keys that embed the realm or are reachable only through a record that carries it, and every scan SHALL stay inside one realm's key space. Resolution in realm B SHALL ignore every role, group and assignment of realm A, even for the same user principal. Realms are hard isolation boundaries: Hearth SHALL NOT inherit permissions across realms.

#### Scenario: A cross-realm leak attempt
- **WHEN** a user holds roles and group memberships in realm A and permissions are resolved in realm B
- **THEN** none of realm A's roles, groups or permissions appear in the result

### Requirement: A token grants nothing outside its realm
A token issued in realm A MUST NOT grant any permission in realm B. Callers that verify tokens MUST validate the `tid` claim against the expected realm.

#### Scenario: A realm A token is presented to realm B
- **WHEN** a token issued in realm A is presented to an endpoint of realm B
- **THEN** the token is not accepted there

### Requirement: Cross-realm administration is explicit
An admin acting across realms MUST hold `hearth.admin` in a token targeted at the appropriate realm, and MUST target the realm explicitly on each request. The admin service MUST NOT perform implicit cross-realm writes.

#### Scenario: A realm admin writes to a peer realm
- **WHEN** an admin of realm A sends a write that targets realm B without a token targeted at realm B that holds `hearth.admin`
- **THEN** the write is refused and realm B is unchanged

### Requirement: Permission resolution is off the hot path
Hearth SHALL resolve permissions on the token-issue path, never on the hot read path. Reading a permission from a token's claims SHALL need no call to the RBAC engine.

#### Scenario: A resource server checks a permission
- **WHEN** a resource server checks `docs.edit` against an embedded-mode access token
- **THEN** it reads the decoded `permissions` claim and makes no call to Hearth

### Requirement: The resolution cache never serves a superseded graph
Hearth MAY memoize the unnarrowed permission set per realm, user and organization. Every mutation of a realm's RBAC graph (role grant or revoke, group member add or remove, direct permission grant or revoke) SHALL invalidate every cached entry of that realm, strictly after the durable storage write. A result computed while a mutation of the same realm was in flight SHALL NOT be cached. Scope narrowing SHALL be applied on every call, on top of the unnarrowed set. The cache SHALL hold at most 50,000 entries, split across 64 shards. When a shard exceeds its share, Hearth SHALL clear that whole shard rather than evict single entries.

#### Scenario: A role is revoked after a cached resolution
- **WHEN** a user's resolution is cached and an admin then revokes one of the user's roles
- **THEN** the next resolution for that user, after the revocation is durable, excludes that role's permissions

#### Scenario: A mutation races a resolution
- **WHEN** a resolution reads storage while a mutation of the same realm commits
- **THEN** that resolution's result is not stored as the current cached value

### Requirement: Simultaneous changes to roles, groups and assignments keep every effect
A change of a role or a group SHALL apply to the record as it is at the moment of the write, on every node of a cluster. A role name and a group slug SHALL have one owner. One combination of subject, role and scope SHALL be at most one assignment.

#### Scenario: A permission is removed during another change
- **WHEN** a permission is removed from a role while a change of its description is under way
- **THEN** the role has the new description and does not have the permission

#### Scenario: One role assigned twice at the same moment
- **WHEN** two requests assign the same role to the same user at the same moment
- **THEN** both answer with the same assignment, and removing it once removes the role from the user

### Requirement: A deleted role or group leaves nothing behind
A deleted role or group SHALL NOT receive an assignment, a member or an organization grant, and SHALL leave no name, membership or assignment behind. An extra organization role SHALL be stored only while the user is a member of the organization.

#### Scenario: A role is assigned while it is deleted
- **WHEN** a role is deleted while an assignment of it is under way
- **THEN** either the assignment answers "not found", or the deletion answers that the role is in use

#### Scenario: A role is renamed while an organization role is granted
- **WHEN** a role is renamed while an extra organization role with its old name is being granted
- **THEN** the member either holds the role under its new name, or the grant answers "not found"

#### Scenario: A member leaves while an extra role is granted
- **WHEN** a member is removed from an organization while an extra organization role is being granted to that member
- **THEN** the grant is refused and no extra role stays stored

### Requirement: Simultaneous changes cannot close a circle
Groups SHALL NOT become members of each other in a circle, and roles SHALL NOT become parents of each other in a circle, also when the changes that would close the circle are made at the same moment.

#### Scenario: Two groups added to each other at the same moment
- **WHEN** one request adds group A to group B while another adds group B to group A
- **THEN** one of them succeeds and the other is refused as a circle

### Requirement: A declared role does not change a role made by hand
When `hearth.yaml` declares a role whose name belongs to a role made by hand, Hearth SHALL take that role over only if it is active, has the same scope kind and grants the same permissions, those of its parents included. A role that left the file and was then changed by hand SHALL count as made by hand. The file SHALL NOT declare a built-in role.

#### Scenario: Other permissions
- **WHEN** the file declares `cashier` with `payments.refund`, and somebody has made a role `cashier` without it
- **THEN** the holders of the existing role get no new permission, and the role stays as it was

#### Scenario: The same permissions
- **WHEN** the file declares a role with the permissions and the scope kind that the role made by hand has
- **THEN** the role follows the file from then on, and its holders keep it

#### Scenario: A role that the file manages
- **WHEN** the file changes the permissions of a role that it already manages, also at the first start after an upgrade
- **THEN** the role has the permissions of the file

#### Scenario: A role that left the file
- **WHEN** a role leaves the file, somebody renames it, and the file then declares the new name with other permissions
- **THEN** the role is not taken over

### Requirement: A role that is not taken over is reported
Hearth SHALL apply the rest of the file when it does not take a role over, and SHALL report that role as a failure of the start or reload. The message SHALL name the role and the ways out.

#### Scenario: A start with such a role
- **WHEN** a single server starts with a file whose role `cashier` meets a different role made by hand
- **THEN** the server starts and says that the file is not applied, its log names `roles.cashier`, and the other roles of the file are stored

### Requirement: What the file builds on a role waits for that role
Hearth SHALL apply a declared role only after every parent that the same file declares is applied in the same run, whatever their order in the file. A role that still waits at the end SHALL stay as it was and SHALL be reported as a failure that names the parent. Hearth SHALL NOT create a declared seed user while a role of that user that the file declares is not applied, and SHALL report the user.

#### Scenario: A child of a role that is not taken over
- **WHEN** the file declares `viewer` and `editor` with the parent `viewer`, and a different role `viewer` was made by hand
- **THEN** `editor` keeps its earlier parents and permissions, and the start names `roles.viewer` and `roles.editor`

#### Scenario: A child listed before its parent
- **WHEN** the file lists a role before its parent
- **THEN** both are applied in one run

#### Scenario: A parent that the file does not declare
- **WHEN** a declared role names a built-in role as its parent, and the file does not declare that role
- **THEN** the role inherits from the built-in role

### Requirement: A role is assigned only where its kind allows
Every role SHALL have a `scope_kind`: `realm`, `organization` or `any`. Hearth SHALL refuse a new realm-scoped assignment of a role of kind `organization`, and a new organization-scoped assignment of a role of kind `realm`, for users and for groups. An extra organization role is an organization-scoped assignment. The check SHALL apply to every way of making an assignment: the admin API, the console, a user import and `hearth.yaml`. A restore SHALL keep the assignments of the archive as they are, and assignments made before this rule SHALL stay valid. The check of `hearth.yaml` SHALL refuse a seed user with a role of kind `organization`. The kind of a parent role SHALL NOT count.

#### Scenario: A realm role for one organization
- **WHEN** an admin assigns a role of kind `realm` with an `org_id`
- **THEN** the request is refused with `400` and no assignment is made

#### Scenario: An organization role for the whole realm
- **WHEN** an admin assigns `org.owner` without an `org_id`
- **THEN** the request is refused with `400` and no assignment is made

#### Scenario: A role of kind any
- **WHEN** an admin assigns a role of kind `any`, with or without an `org_id`
- **THEN** the assignment is made

### Requirement: A reload reports holders it takes over a token limit
When a reload of `hearth.yaml` changes the permissions, the parents or the status of a role, and holders of that role or of a role inheriting from it are then over a token limit, Hearth SHALL log a warning with the number of these users, the name of the limit and its value. The warning SHALL NOT name the users. The reload SHALL be applied. At most 100 000 holders are checked in one reload of a realm.

#### Scenario: A file role grows past the limit
- **WHEN** a reload gives a role 101 permissions, and three users hold it directly, through a group and as an extra organization role
- **THEN** the log holds one warning with 3 users, `permissions_per_token` and 100

#### Scenario: The same file again
- **WHEN** the file is loaded again without a change to its roles
- **THEN** no such warning is logged

### Requirement: The file check and the engine measure role chains alike
The check of `hearth.yaml` SHALL use the same limit for a chain of parent roles as a write through the API, and its result SHALL NOT depend on the order of the roles in the file. A file with a longer chain SHALL be refused with the name of the role at its lower end.

#### Scenario: A chain that is too long, in either order
- **WHEN** a file declares a chain of 12 roles, the top role first or last
- **THEN** the file is refused, and the error names the role at the lower end

#### Scenario: The longest allowed chain
- **WHEN** a file declares a chain of 11 roles, the top role first or last
- **THEN** the file is accepted

