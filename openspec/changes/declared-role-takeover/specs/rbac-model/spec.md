## ADDED Requirements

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
