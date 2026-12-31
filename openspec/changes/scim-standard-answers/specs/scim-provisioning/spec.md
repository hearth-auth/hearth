## MODIFIED Requirements

### Requirement: SCIM writes are carried out in full or refused

Hearth SHALL carry out a SCIM write in full, or answer a SCIM error (RFC 7644 §3.12) and change nothing. A body that is not a valid SCIM request, and a PATCH without a non-empty `Operations` list, SHALL answer `400` with `invalidSyntax`. A PATCH path that Hearth does not support SHALL answer `400` with `invalidPath`, and a `remove` without a path `400` with `noTarget`. `POST` and `PUT` MAY ignore attributes that Hearth does not store, and SHALL ignore `meta`. A PATCH of a user SHALL ignore the profile attributes of RFC 7643 that Hearth does not store (`title`, `nickName`, `profileUrl`, `userType`, `preferredLanguage`, `locale`, `timezone`, `phoneNumbers`, `ims`, `photos`, `addresses`, `x509Certificates` and the parts of `name` other than `givenName` and `familyName`) and the attributes of the enterprise user extension, and SHALL carry out the rest of the request. A PATCH of `password`, `groups`, `roles`, `entitlements`, an unknown name or a malformed path SHALL answer `400` with `invalidPath` and change nothing. Hearth SHALL read attribute names in any letter case, with or without the core schema URN in front (RFC 7643 §2.1).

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

#### Scenario: A leaver whose job title changed
- **WHEN** a client sends a PATCH that replaces `title` and sets `active` to `"False"`
- **THEN** Hearth answers `200` and the user is disabled

#### Scenario: A PATCH of a password
- **WHEN** a client sends a PATCH that replaces `password` and `active`
- **THEN** Hearth answers `400` with `invalidPath`, and the status of the user stays

## ADDED Requirements

### Requirement: SCIM filters answer or refuse

A filter on `/Users` or `/Groups` SHALL read each attribute that it names from the resource as Hearth shows it, with or without the core schema URN in front. A filter that names an attribute Hearth cannot compare SHALL answer `400` with `invalidFilter`. It SHALL NOT answer an empty list, because a client reads that as "there is none".

`members eq "<id>"` and `members.value eq "<id>"` on `/Groups` SHALL find the groups that have this user as a member, alone and combined with `and` and `or`. An `eq` on `id`, `externalId` or `members`, alone or combined with `and`, SHALL work in a realm with any number of groups. A filter that has to read every user or every group SHALL answer `400` with `tooMany` in a realm with more than 10,000 of them.

#### Scenario: Is a user in a group
- **WHEN** a client filters `/Groups` with `id eq "<group>" and members eq "<user>"` for a member of the group
- **THEN** the answer holds the group

#### Scenario: An attribute Hearth does not store
- **WHEN** a client filters `/Users` with `title eq "Engineer"`
- **THEN** Hearth answers `400` with `invalidFilter`

### Requirement: SCIM answers have the form of the standard

`/Schemas` and `/ResourceTypes` SHALL answer a ListResponse, and `/Schemas/{id}` and `/ResourceTypes/{id}` one definition (RFC 7644 §4). Lists, resources and errors SHALL have the media type `application/scim+json`.

Every refusal by the SCIM endpoints SHALL be a SCIM error (RFC 7644 §3.12), also `404` for an address that does not exist and `405` with `Allow` for a method that the resource does not take. The one exception is `realm_mismatch`, which keeps its own form (see "SCIM under the realm path"). A `401` SHALL carry `WWW-Authenticate`, and a `429` of a rate limit `Retry-After`. A create in a realm that has reached its user limit SHALL answer `429` with `HEARTH_QUOTA_EXCEEDED` in `detail` and without `Retry-After`. The limits for all requests to the server run before the endpoints and keep their own form. A `startIndex` below 1 SHALL be read as 1 and a `count` below 0 as 0 (RFC 7644 §3.4.2.4). A create in a realm that requires a user attribute without `ask_user` SHALL answer `400` with `invalidValue` and name the attribute.

#### Scenario: A client reads the schemas first
- **WHEN** a client sends `GET /Schemas`
- **THEN** the answer is a ListResponse with the user and the group schema in `Resources`

#### Scenario: An address that does not exist
- **WHEN** a client sends `GET /Me`
- **THEN** Hearth answers `404` with a SCIM error

### Requirement: The audit log names what SCIM changed

The event of a SCIM update of a user or a group SHALL name the attributes that this write changed. It SHALL NOT hold their values, except the new status of a user and the `externalId`, which is the directory's key for the entry. The event of a member who joins or leaves a group SHALL name the group.

The events for a user that SCIM created, updated or deleted and for a member that SCIM added or removed SHALL name the provisioning token or the administrator as the actor. Events that follow from such a change, for example the end of the user's sessions, name the same actor as after a change by an administrator.

#### Scenario: A directory disables a user
- **WHEN** a client sets `active` to `false` with the provisioning token
- **THEN** the audit log has a `scim_user_updated` event with `changed: ["active"]`, `active: false` and the token as the actor
