## Why

Some identity providers could not work with Hearth's SCIM endpoints although their requests were valid. A PATCH that changes a job title together with `active` was refused as a whole, so a leaver stayed active. A filter on group members answered an empty list for a real member. `/Schemas` and `/ResourceTypes` did not have the form of the standard, and some refusals were HTML pages. The audit log did not say what a directory had changed.

## What Changes

- A PATCH ignores the profile attributes that Hearth does not store, as `POST` and `PUT` do. It still refuses `password`, `groups`, `roles`, `entitlements` and unknown names.
- Filters read `members` on groups and every attribute that the answer shows. A filter that Hearth cannot answer gets `400 invalidFilter`; before, some got an empty list.
- `/Schemas` and `/ResourceTypes` answer a ListResponse. **BREAKING** for a client that read the bare array.
- Every refusal by the SCIM endpoints is a SCIM error, also for an unknown address or method. `401` has `WWW-Authenticate` and `429` has `Retry-After`.
- The audit events of SCIM updates name the changed attributes, the group and the actor.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `scim-provisioning`: PATCH of attributes that are not stored; requirements for filters, the form of answers and the audit log.
