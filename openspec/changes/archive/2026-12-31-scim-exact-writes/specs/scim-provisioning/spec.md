## ADDED Requirements

### Requirement: SCIM writes are carried out in full or refused

Hearth SHALL carry out a SCIM write in full, or answer a SCIM error (RFC 7644 §3.12) and change nothing. A body that is not a valid SCIM request, and a PATCH without a non-empty `Operations` list, SHALL answer `400` with `invalidSyntax`. A PATCH path that Hearth does not support SHALL answer `400` with `invalidPath`, and a `remove` without a path `400` with `noTarget`. `POST` and `PUT` MAY ignore attributes that Hearth does not store, and SHALL ignore `meta`. Hearth SHALL read attribute names in any letter case, with or without the core schema URN in front (RFC 7643 §2.1).

A `PUT` or PATCH of a group SHALL store the name, the `externalId` and up to 1,000 member changes in one step. A `POST` SHALL store the group and then its members, and SHALL remove the group again when the members cannot be stored; it SHALL say so in the error if it could not. For a `PUT` or PATCH, Hearth MAY store a larger member change in several steps. If a later step fails, the request SHALL answer an error that says that a part is stored, and the same request sent again SHALL finish the change. If the request has `If-Match`, the client SHALL first read the group again and send its current `ETag`. A member who leaves a group SHALL lose the organization roles of that group in the same step. When two requests replace the whole member list at once, one list SHALL win as a whole.

#### Scenario: Two directories replace a group at once
- **WHEN** two `PUT` requests with different member lists arrive at the same moment
- **THEN** the group has the members of one of the two requests, and no mix of both

#### Scenario: The operation list has the wrong name
- **WHEN** a client sends a PATCH without `Operations`
- **THEN** Hearth answers `400` with `invalidSyntax`

#### Scenario: A create is refused
- **WHEN** a client creates a user with an `externalId` that another user has
- **THEN** Hearth answers `409` with `uniqueness`
- **AND** no user is created, and the same request with another `externalId` succeeds

### Requirement: SCIM user attributes

A user SHALL have one address. `userName` and the primary email SHALL be the same address, and Hearth SHALL answer `400` with `invalidValue` when a request names two. A PATCH of either one SHALL move the address of the user. A request with two different primary addresses, and a PATCH that adds a second address, lists several addresses without a primary one or removes the address, SHALL answer `400` with `invalidValue`.

A PATCH SHALL change only the attributes it names; a change of one part of the name SHALL keep the other. A `PUT` or PATCH that does not name `active` or `displayName` SHALL keep the status or the display name of the user. Hearth SHALL read `active`, and `primary` of an email, as a boolean or as the text `true` or `false` in any letter case. `active: false` SHALL disable the user and end the user's sessions and refresh tokens.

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

SCIM SHALL NOT remove an owner or administrator of an organization, and SHALL NOT add or remove a user who holds an admin permission that the caller lacks. Such a request SHALL answer `403` and change nothing. This holds also for a member who gets the role while the request runs.

A request that adds a member to a suspended organization, or that adds a member and leaves the organization with more members than its limit, SHALL answer `403` and change nothing. The limit SHALL count the members after the change. Deleting a group SHALL leave no membership of it, also when a member is added at the same moment.

Hearth SHALL accept any group name. It SHALL choose another slug when the slug made from the name is taken or reserved.

#### Scenario: One member is removed
- **WHEN** a client sends `remove` with the path `members[value eq "<id>"]`
- **THEN** that member is removed and the others stay

#### Scenario: A replace leaves out an administrator
- **WHEN** a client replaces the members of a group and the new list lacks an administrator of the organization
- **THEN** Hearth answers `403`
- **AND** no member is added or removed

#### Scenario: A full group exchanges a member
- **WHEN** a client replaces one member of a group that has reached its member limit
- **THEN** the change is carried out

#### Scenario: A list over the limit
- **WHEN** a client sends a `PUT` with a new name and more members than the limit
- **THEN** Hearth answers `403`, and the name and the members stay

### Requirement: SCIM versions and concurrent writes

Each change to a user, a group or the members of a group SHALL give the resource a new `ETag`. For a `PUT` or PATCH with `If-Match`, Hearth SHALL compare the version in the same step as the write and SHALL answer `412` when it is not current. An `externalId` SHALL belong to at most one user and one group of a realm, for any number of requests at once and on every cluster node.

#### Scenario: Two updates of one version
- **WHEN** two clients send a PATCH with the same `If-Match` at the same moment
- **THEN** one succeeds and the other answers `412`

#### Scenario: Two creates with one external ID
- **WHEN** two requests create a user with the same `externalId` at the same moment
- **THEN** one user is created and the other request answers `409`
