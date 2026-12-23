## Why

A first-party app signs users in without a consent screen, and its tokens carry the user's full permissions, admin permissions included. Whoever controls such an app acts with the authority of everyone who signs in to it. So controlling one needs the realm's full admin permission, not the permission to manage apps.

## What Changes

- **BREAKING:** creating a first-party app, making an app first-party, and changing, deleting or regenerating the secret of a first-party app need `hearth.admin`. A caller with `hearth.clients.admin` only gets `403`.
- `hearth.clients.admin` keeps full control of third-party apps, and still lists and reads every app.
- The web console is unchanged: it already needs `hearth.admin`. Dynamic client registration is unchanged: it registers third-party apps only.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rbac-admin-api`: which admin controls a first-party app.

## Impact

- **Code:** `src/protocol/http/auth.rs`, `src/protocol/http/admin/clients.rs`, `src/protocol/http/oauth/registration.rs`.
- **API:** `403` from `POST /clients`, `POST /admin/applications`, `PATCH` and `DELETE /admin/applications/{id}` and `POST /admin/applications/{id}/regenerate-secret` for a first-party app without `hearth.admin`.
- **Operators:** a script that registers first-party apps needs a token of a user with the `realm.admin` role.
