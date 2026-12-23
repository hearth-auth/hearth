## ADDED Requirements

### Requirement: SCIM writes are carried out in full or refused

Hearth SHALL carry out a SCIM write in full, or answer a SCIM error (RFC 7644 §3.12) and change nothing. A body that is not a valid SCIM request, and a PATCH without a non-empty `Operations` list, SHALL answer `400` with `invalidSyntax`. A PATCH path that Hearth does not support SHALL answer `400` with `invalidPath`, and a `remove` without a path `400` with `noTarget`. `POST` and `PUT` MAY ignore attributes that Hearth does not store. Hearth SHALL read attribute names in any letter case, with or without the core schema URN in front (RFC 7643 §2.1).

Hearth stores the members of a group one after the other. If the storage fails in between, the request SHALL answer an error that says how many members were added and removed.

#### Scenario: The operation list has the wrong name
- **WHEN** a client sends a PATCH without `Operations`
- **THEN** Hearth answers `400` with `invalidSyntax`

#### Scenario: A create is refused
- **WHEN** a client creates a user with an `externalId` that another user has
- **THEN** Hearth answers `409` with `uniqueness`
- **AND** no user is created, and the same request with another `externalId` succeeds

### Requirement: SCIM user attributes

A user SHALL have one address. `userName` and the primary email SHALL be the same address, and Hearth SHALL answer `400` with `invalidValue` when a request names two. A PATCH of either one SHALL move the address of the user. A PATCH that adds a second address or removes the address SHALL answer `400` with `invalidValue`.

A PATCH SHALL change only the attributes it names; a change of one part of the name SHALL keep the other. A `PUT` or PATCH that does not name `active` SHALL keep the status of the user. Hearth SHALL read `active`, and `primary` of an email, as a boolean or as the text `true` or `false` in any letter case. `active: false` SHALL disable the user and end the user's sessions and refresh tokens.

#### Scenario: A profile update of a disabled user
- **WHEN** a client sends a `PUT` without `active` for a disabled user
- **THEN** the user stays disabled

#### Scenario: Active in another spelling
- **WHEN** a client sends a `PUT` with `"Active": false`
- **THEN** the user is disabled

#### Scenario: The address changes
- **WHEN** a client sends a PATCH that replaces `userName`
- **THEN** the user signs in with the new address, and `userName` and the primary email show it

#### Scenario: Active as text
- **WHEN** a client sends a PATCH with `active` as the text `"False"`
- **THEN** the user is disabled and the user's refresh tokens stop working

### Requirement: SCIM group members

A PATCH `add` SHALL keep the members it does not name, with or without a path. A `remove` with the path `members[value eq "<id>"]` SHALL remove that member. A removed member SHALL lose the access that the organization gave at the next token issue or refresh.

SCIM SHALL NOT remove an owner or administrator of an organization, and SHALL NOT add or remove a user who holds an admin permission that the caller lacks. Such a request SHALL answer `403` and change nothing.

Hearth SHALL accept any group name. It SHALL choose another slug when the slug made from the name is taken or reserved.

#### Scenario: One member is removed
- **WHEN** a client sends `remove` with the path `members[value eq "<id>"]`
- **THEN** that member is removed and the others stay

#### Scenario: A replace leaves out an administrator
- **WHEN** a client replaces the members of a group and the new list lacks an administrator of the organization
- **THEN** Hearth answers `403`
- **AND** no member is added or removed

### Requirement: SCIM versions and concurrent writes

Each change to a user, a group or the members of a group SHALL give the resource a new `ETag`. For a `PUT` or PATCH with `If-Match`, Hearth SHALL compare the version in the same step as the write and SHALL answer `412` when it is not current. An `externalId` SHALL belong to at most one user and one group of a realm, for any number of requests at once and on every cluster node.

#### Scenario: Two updates of one version
- **WHEN** two clients send a PATCH with the same `If-Match` at the same moment
- **THEN** one succeeds and the other answers `412`

#### Scenario: Two creates with one external ID
- **WHEN** two requests create a user with the same `externalId` at the same moment
- **THEN** one user is created and the other request answers `409`
