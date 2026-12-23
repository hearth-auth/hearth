## Why

A tool deny counted only in the tool check, which reads the denies of a token first. The other
places that answer from permissions (the decision endpoint, introspection, `/v1/me/permissions` and
the token itself) still named the denied permission beside the deny. A token exchange could lose the
deny, and so could a permission that `hearth.yaml` no longer declares.

## What Changes

- Permission resolution takes out every tool permission that a deny of the user covers, by the name
  of the tool or by a tool group, and keeps the deny in the list.
- A token exchange keeps the denies of both sides.
- A deny stays when its permission is no longer declared, and when its organization is suspended.
- Denies do not count towards the 100 permissions that a token may carry.

## Capabilities

### Modified Capabilities
- `tool-permissions`: a deny holds wherever Hearth answers from permissions.
- `rbac-token-claims`: a narrowed token carries the deny without the permissions that it denies.

## Impact

Permission resolution, the token exchange and live resolution. The token of a user with both
`tool.x.invoke` and `tool.x.deny` carries only the deny. Requests that a tool check refused are
refused as before.
