# scim-provisioning Specification

## Purpose
Where the SCIM 2.0 provisioning endpoints live and how a request selects its realm.
## Requirements
### Requirement: SCIM under the realm path

Hearth SHALL serve SCIM 2.0 at `/realms/{realm_name}/scim/v2`, where `{realm_name}` is the realm's name. Every SCIM endpoint SHALL be available under this base: `/Users`, `/Users/{id}`, `/Groups`, `/Groups/{id}`, `/ServiceProviderConfig`, `/ResourceTypes` and `/Schemas`.

The path SHALL select the realm. A realm-path request SHALL NOT need an `X-Realm-ID` header. When a realm-path request carries `X-Realm-ID`, the header MUST name the same realm as the path. Otherwise Hearth SHALL refuse the request with `400` and the error `realm_mismatch`, before any credential check. When `{realm_name}` names no realm, Hearth SHALL answer `404`.

A realm-path request SHALL authenticate exactly as a `/scim/v2` request for the same realm does. A realm with a SCIM provisioning token SHALL accept that token. A realm without one SHALL accept an admin access token issued by that realm. A credential of one realm SHALL NOT act on another realm through that realm's path: Hearth SHALL answer `401`. A DPoP-bound access token SHALL need a valid DPoP proof for the realm-path URL, as on `/scim/v2`.

The URLs that SCIM writes SHALL use the base path of the request. A resource's `meta.location` and the `Location` header of a create SHALL start with `/realms/{realm_name}/scim/v2` on a realm-path request, and with `/scim/v2` on a `/scim/v2` request.

Hearth SHALL keep serving SCIM at `/scim/v2`, where the `X-Realm-ID` header selects the realm.

#### Scenario: An IdP provisions with the realm's provisioning token

- **WHEN** realm `acme` has a SCIM provisioning token
- **AND** a client sends `POST /realms/acme/scim/v2/Users` with that token and no `X-Realm-ID` header
- **THEN** Hearth answers `201`
- **AND** the user exists in realm `acme`
- **AND** `meta.location` and the `Location` header are `/realms/acme/scim/v2/Users/{id}`
- **AND** a `GET` of that location with the same token answers `200` with the same user

#### Scenario: An admin provisions with an admin access token

- **WHEN** realm `acme` has no SCIM provisioning token
- **AND** a user of `acme` who holds the `realm.admin` role sends `POST /realms/acme/scim/v2/Users` with their access token and no `X-Realm-ID` header
- **THEN** Hearth answers `201`
- **AND** the user exists in realm `acme`

#### Scenario: The header names another realm

- **WHEN** a client sends `POST /realms/acme/scim/v2/Users` with `X-Realm-ID` set to the ID of realm `globex`
- **THEN** Hearth answers `400` with the error `realm_mismatch`
- **AND** no user is created in either realm

#### Scenario: The realm name is unknown

- **WHEN** a client sends `GET /realms/no-such-realm/scim/v2/Users`
- **THEN** Hearth answers `404`

#### Scenario: A provisioning token is used on another realm's path

- **WHEN** a client sends `POST /realms/globex/scim/v2/Users` with the SCIM provisioning token of realm `acme`
- **THEN** Hearth answers `401`
- **AND** no user is created

#### Scenario: An admin token is used on another realm's path

- **WHEN** a client sends `POST /realms/globex/scim/v2/Users` with an admin access token issued by realm `acme`
- **THEN** Hearth answers `401`
- **AND** no user is created

#### Scenario: A DPoP-bound token is replayed as a plain Bearer

- **WHEN** a client sends `GET /realms/acme/scim/v2/Users` with a DPoP-bound access token of `acme` and no DPoP proof
- **THEN** Hearth answers `401`

#### Scenario: The header mount still works

- **WHEN** a client sends `POST /scim/v2/Users` with `X-Realm-ID` set to the ID of realm `acme` and the realm's provisioning token
- **THEN** Hearth answers `201`
- **AND** `meta.location` is `/scim/v2/Users/{id}`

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

