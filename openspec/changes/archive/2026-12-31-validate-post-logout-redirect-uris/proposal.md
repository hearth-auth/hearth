## Why

An OAuth client's `post_logout_redirect_uris` were stored verbatim on every write path, so an administrator or a `hearth.yaml` application could register any string — a `javascript:` URI, a wildcard, a fragment, a non-loopback `http` URI — as a sign-out target. The end-session endpoint only redirects to a registered value, so an unchecked entry widened what that allowlist could hold. Redirect URIs and the back-channel and front-channel logout URIs were already validated on the same paths; `post_logout_redirect_uris` were the gap.

## What Changes

- When a client's `post_logout_redirect_uris` are set through the admin API, the `hearth.yaml` application config, or config reconcile, each entry is validated by the same rules as a redirect URI: absolute; `https`, or `http` only for a loopback host; a native-app custom scheme; no fragment; no wildcard.
- An invalid entry is refused with `400` (admin API) or a config-check error (`hearth.yaml`), so a `hearth.yaml` holding one no longer starts.
- The backup/restore and record-import path is left unchanged, so a value stored before this check still loads; a value is re-checked only when the field is sent again.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rp-initiated-logout`: registered post-logout redirect URIs are validated when stored.

## Impact

- **Code:** `src/identity/engine/oauth_clients.rs`, `src/config/validate/applications.rs`, `src/identity/validation.rs` (re-export), `src/identity/mod.rs`.
- **Operators:** a `hearth.yaml` whose `post_logout_redirect_uris` hold a value that breaks the rules fails the config check at startup, as a bad `redirect_uris`, back-channel or front-channel logout URI already does.
