## ADDED Requirements

### Requirement: What leaves hearth.yaml is switched off
On each start and reload Hearth SHALL switch off every connector, role and permission that `hearth.yaml` declared earlier and no longer names, also when the whole block that held it is absent. Hearth SHALL NOT delete it, and SHALL switch the same object on again when its entry returns. A connector that is off SHALL answer as an unknown one, and SHALL keep the links of its users. Built-in roles and permissions SHALL stay active. A group that leaves the file SHALL keep its members and roles, and SHALL become editable in the console.

#### Scenario: The federation block is removed
- **WHEN** a realm no longer has a `federation` block and Hearth reconciles
- **THEN** no user can sign in with a connector of that realm

#### Scenario: A connector returns
- **WHEN** the connector is declared again under the same key
- **THEN** a user who was linked to it before signs in to the same account

#### Scenario: The roles block is removed
- **WHEN** a realm no longer has a `roles` block and Hearth reconciles
- **THEN** the roles that the file declared are archived

#### Scenario: A file declares one permission
- **WHEN** a realm declares a `permissions` list without the built-in names
- **THEN** the built-in permissions stay active

### Requirement: A role that cannot be applied is refused
Hearth SHALL refuse a `hearth.yaml` with a role that names an unknown parent, that is declared twice, that has the name of a built-in role, whose name Hearth would not store, that holds a `hearth.*` permission, or whose `scope_kind` is not `realm`, `organization` or `any`. The order of the roles in the file SHALL NOT matter. A parent MAY be a built-in role. When roles, permissions, scopes or groups cannot be stored, the file SHALL NOT count as applied: a server that starts SHALL keep running with what is stored and name the part, and a reload SHALL fail.

#### Scenario: A parent that does not exist
- **WHEN** the operator runs `hearth config validate` on a file with a role whose parent is neither declared nor built in
- **THEN** the check fails and names the role and the parent

#### Scenario: A built-in role in the file
- **WHEN** the file declares `realm.admin`
- **THEN** the check fails and names the role, and its holders keep their permissions

#### Scenario: A built-in role that an earlier file changed
- **WHEN** Hearth starts with a store in which an earlier file took permissions from `realm.admin`
- **THEN** the role has its built-in permissions again

#### Scenario: A role before its parent
- **WHEN** a role stands before its parent in the file
- **THEN** both roles are applied

### Requirement: Only a list of realms switches realms off
Hearth SHALL leave every stored realm as it is when `hearth.yaml` has no `realms` key, or a `realms:` key with nothing behind it. An empty list, `realms: {}`, SHALL switch every realm off.

#### Scenario: A template leaves the key empty
- **WHEN** a reload meets `realms:` with nothing behind it
- **THEN** every realm stays active

### Requirement: An application that is switched off is unknown
The authorization endpoints SHALL answer a request for an application that is switched off as they answer a request for an unknown application.

#### Scenario: An application left the file
- **WHEN** a signed-in user follows a link of an application that is no longer in the file
- **THEN** Hearth answers `400` with the page for an unknown application
