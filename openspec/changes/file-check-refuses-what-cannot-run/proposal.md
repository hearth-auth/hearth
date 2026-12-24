## Why

`hearth config validate` said that a file is valid when the server then refused to start with it, or applied only a part of it. Some mistakes changed the meaning of the file without a message: a realm that is written twice, or `applications` beside `oauth_clients`, took working applications offline.

## What Changes

- **BREAKING:** the check refuses repeated names, `applications` beside `oauth_clients`, an identity provider that lacks a value, and settings that stop the server at its start.
- **BREAKING:** `type: microsoft` is refused, because it accepts every tenant. A tenant is connected with `type: oidc`.
- **BREAKING:** a claim mapping for `roles` or `groups` may only use the user's own roles or groups.
- **BREAKING:** `oidc.enforce_nonces` and `oidc.require_pkce_for_confidential_clients`, which had no effect, are refused.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `custom-permissions`: the sources that the claims `roles` and `groups` accept; the examples use the nested form of `source`.
- `rbac-admin-api`: one added requirement.

## Impact

- **Code:** `src/config/validate/`, `src/config/reconcile/federation.rs`, `src/rbac/registry.rs`, `src/cli/serve/guards.rs`.
- **Docs:** configuration reference, federation guide and examples, client-scoped roles, upgrade guide.
