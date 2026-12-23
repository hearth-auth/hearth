## Why

No admin route is limited to one organization: `GET /admin/users` lists every user of the realm. So an admin permission that a user holds in one organization must not open these routes. Hearth needs a rule for what such an assignment means, and must refuse new ones instead of accepting an assignment that does nothing.

## What Changes

- **Admin routes count realm-wide permissions only.** A token issued for an organization can carry permissions held only there. The admin API, SCIM with an admin token, dynamic client registration and the session-version feed ignore those, whatever their name.
- **BREAKING: an admin role is assigned for the realm.** Assigning a role that grants a `hearth.*` permission for one organization is refused with `400`, in the REST API and the console. That includes adding it as an extra organization role.
- Existing organization-scoped assignments stay stored. They open no admin route.
- The rule that protects a user who outranks a sub-admin is unchanged: it still counts organization-scoped admin permissions.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rbac-admin-api`: admin permissions work in the whole realm or not at all.

## Impact

- **Code:** `src/protocol/admin_auth.rs` and its callers in `src/protocol/http/` and `src/protocol/web/admin/`; one new `RbacError` variant.
- **API:** `400 invalid_request` from `POST /admin/users/{id}/roles`, `POST /admin/groups/{id}/roles` and `POST /admin/organizations/{id}/members/{user_id}/roles` for such a role.
