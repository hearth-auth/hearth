## Why

A user can agree that an outside app reads their mail, but the token of the app carried no permission.
Hearth's tool endpoint and the decision endpoint refused every tool, and no setting changed that.

## What Changes

- The access token of a third-party app carries the tool permissions of the scopes that the user agreed
  to and holds. Roles, groups and every other permission stay out.
- The consent page and the device page list the tools and tool groups of each scope.
- A tool deny is in the token only when it touches a granted tool or group.
- Hearth's live answers check the consent: after it is withdrawn they give no tool, and when a scope
  means more than the user agreed to, they give only the tools that the user agreed to.
- A scope that an administrator takes from `declared_scopes` of a third-party app is left out of its next
  tokens and of the live answers.

## Capabilities

### Modified Capabilities

- `custom-permissions`

## Impact

`src/identity/engine/token_claims.rs`, `src/identity/engine/scope_grant.rs`, `src/rbac/resolve.rs`.
