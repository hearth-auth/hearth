## Why

The server asks for consent again when a scope gets a permission more or when a new claim reaches the application. But the page showed only the scopes and their texts, and marked them "Previously granted". The user could not see what they were asked to agree to.

## What Changes

- The consent page and the page for a device show the permissions of each scope, the claims the application receives and the organization.
- What an earlier consent did not cover is marked as new. A scope with a new permission is not marked as previously granted.
- "Approve" with no scope selected is a refusal. Before, it answered `500` and stored an empty consent.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `custom-permissions`: what the consent page shows.

## Impact

- **Code:** `src/protocol/web/consent_view.rs`, `src/identity/engine/consent.rs`. No change to what is stored.
