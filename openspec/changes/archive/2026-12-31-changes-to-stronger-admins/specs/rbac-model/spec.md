## ADDED Requirements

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
