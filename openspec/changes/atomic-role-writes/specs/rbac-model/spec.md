## ADDED Requirements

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
