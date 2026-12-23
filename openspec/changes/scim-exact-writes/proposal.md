## Why

Some SCIM requests were carried out in part and still answered success: a `userName` that was not stored, a PATCH that changed attributes it did not name, a group member that stayed after a removal. Other valid requests that identity providers send were refused. A directory needs one of two answers: the change is made, or an error says that it is not.

## What Changes

- A SCIM write is carried out in full or answers a SCIM error and changes nothing. A body or an operation list that Hearth cannot read answers `400`.
- **BREAKING**: `userName` and the primary email must be the same address. A change of either one moves the user's address.
- A PATCH changes only the attributes it names. A `PUT` or PATCH without `active` keeps the status of the user. `active` can also be the text `"True"` or `"False"`. Attribute names are read in any letter case.
- Group PATCH accepts `members[value eq "<id>"]` and an `add` without a path.
- **BREAKING**: SCIM cannot remove an owner or administrator of an organization, and cannot add a user whose admin permissions the caller lacks. It answers `403`.
- A member change gives the group a new version. `If-Match` is checked in the same step as the write.
- An `externalId` is stored in one step with its user or group, and belongs to at most one of each.
- A SCIM provisioning token can create a user again under a reserved address.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `scim-provisioning`: requirements for user writes, group writes and concurrent writes.
- `abuse-prevention`: A-20 gets an exception for the SCIM provisioning token.
