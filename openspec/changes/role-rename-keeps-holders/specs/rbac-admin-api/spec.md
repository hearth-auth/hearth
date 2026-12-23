## ADDED Requirements

### Requirement: A role's name decides nothing about who holds it
Renaming a role SHALL keep every holder of the role, including the members who hold it as an extra organization role, and SHALL list the role under its new name. A role that takes a name no other role has, by creation, by rename, from `hearth.yaml` or by a restore, SHALL NOT be conferred on anyone who held an earlier role of that name. The role and its extra organization roles SHALL change in one atomic write. A node SHALL apply its own role writes one at a time, so that two roles never get one name there. This requirement does not cover role writes that two cluster nodes take at the same moment.

#### Scenario: A renamed role
- **WHEN** a member holds the extra organization role `billing` and an admin renames `billing` to `finance`
- **THEN** the member's next token for that organization carries the same permissions
- **AND** `GET /admin/organizations/{id}/members/{user_id}/roles` lists `finance`

#### Scenario: Another role takes the old name
- **WHEN** an admin then gives another role the name `billing`
- **THEN** the member does not hold that role
