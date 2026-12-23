## ADDED Requirements

### Requirement: Realm and organization changes at the same moment keep both effects
A change of a realm or an organization SHALL apply to the record as it is at the moment of the write, on every node of a cluster. A change that started before a suspension or a deletion SHALL NOT undo it.

#### Scenario: A realm is suspended during a settings change
- **WHEN** a realm is suspended after a settings change has read the realm and before the change is stored
- **THEN** the realm has the new settings and stays suspended

#### Scenario: An organization is deleted during a change
- **WHEN** an organization is deleted while a change to it is under way
- **THEN** the change answers "not found" and the organization stays deleted

### Requirement: Nodes that start together apply the whole configuration
When several nodes apply `hearth.yaml` at the same moment, a node that finds a declared object already created by another node SHALL treat it as existing and continue. This covers realms, roles, groups, protected resources, seed users, applications and sign-in providers, and each of them SHALL exist once afterwards. Restoring an archived realm at the start SHALL NOT undo a suspension made in the meantime.

#### Scenario: Two nodes start with the same file
- **WHEN** two nodes start at the same moment with a realm that does not exist yet
- **THEN** both apply the whole file and every declared object exists once

### Requirement: An inactive realm does not stop the configuration
When a declared realm is suspended, the start SHALL apply its settings, permissions, roles, scopes and groups, leave out the rest of its declaration, name the realm in a warning, and continue with the other realms.

#### Scenario: One of several realms is suspended
- **WHEN** a node starts with a file that declares a suspended realm and other realms
- **THEN** the other realms are applied in full, the suspended realm stays suspended, and a warning names it

### Requirement: A realm name has one owner
Creating, importing or renaming a realm SHALL be refused as a duplicate when another realm has the name, also when both requests arrive at the same moment on different nodes. Deleting a realm SHALL free its name only if the name belongs to that realm.

#### Scenario: A rename to a name in use
- **WHEN** a realm is renamed to the name of another realm
- **THEN** the request is refused as a duplicate and both realms keep their names

### Requirement: The session limit holds for simultaneous sign-ins
When a realm caps concurrent sessions per user, Hearth SHALL decide the limit in the same write that stores the new session, on every node of a cluster.

#### Scenario: Two sign-ins for the last session
- **WHEN** a user has one session, the limit is two, and two sign-ins arrive at the same moment
- **THEN** under `reject_new` one is refused, and under `evict_oldest` two sessions remain
