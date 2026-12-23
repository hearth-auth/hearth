## Why

A `tool.{name}.deny` or `toolgroup.{name}.deny` permission restricts its holder. Scope narrowing
treated it like any other permission and could leave it out of the token, so a tool check that
reads the token did not see it.

## What Changes

- Every deny that the user holds stays in the token's `permissions`, whatever scope was asked for.
  The same holds for live resolution.

## Capabilities

### Modified Capabilities
- `rbac-token-claims`: narrowing keeps tool denies.

## Impact

Permission resolution. A narrowed token of a user with a tool deny carries that permission too.
