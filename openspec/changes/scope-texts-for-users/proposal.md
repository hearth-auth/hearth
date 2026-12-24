## Why

`hearth.yaml` asks for a `display_name` for every scope bundle, and allows a `description`. The pages
where a user approves an application showed only the scope's name, such as `read:docs`.

## What Changes

- The consent page, the device page, the user's lists of applications and the administrator's list of
  a user's applications show the `display_name` and the `description` of each scope bundle, beside the
  scope's name.
- The consent page and the device page name the protected resource that the approval is for.
- The OIDC standard scopes have fixed texts.

## Capabilities

### Modified Capabilities
- `custom-permissions`: what a user sees about a scope.

## Impact

Operators: the texts of the scope bundles and protected resources in `hearth.yaml` are now visible to users. Read them once.
