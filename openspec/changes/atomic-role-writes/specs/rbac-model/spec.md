## ADDED Requirements

### Requirement: Simultaneous changes to roles, groups and assignments keep every effect
A change of a role or a group SHALL apply to the record as it is at the moment of the write, on every node of a cluster. A role name and a group slug SHALL have one owner. One combination of subject, role and scope SHALL be at most one assignment. A deleted role or group SHALL NOT receive an assignment, a member or an organization grant.

#### Scenario: A permission is removed during another change
- **WHEN** a permission is removed from a role while a change of its description is under way
- **THEN** the role has the new description and does not have the permission

#### Scenario: One role assigned twice at the same moment
- **WHEN** two requests assign the same role to the same user at the same moment
- **THEN** both answer with the same assignment, and removing it once removes the role from the user

#### Scenario: A role is assigned while it is deleted
- **WHEN** a role is deleted while an assignment of it is under way
- **THEN** either the assignment answers "not found", or the deletion answers that the role is in use
