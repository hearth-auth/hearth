## Why

A realm setting could be changed in two places: `hearth.yaml`, and the admin API or the console. The next start or reload put the file's value back, so a change made through the API was lost without a message. `hearth.yaml` is now the only home of a setting.

## What Changes

- **BREAKING:** the admin API and the console refuse each write of a realm setting with `405`, and the answer names `hearth.yaml`.
- **BREAKING:** the console's config editor no longer writes the file. It checks a copy, compares it and offers it as a download, with literal secrets hidden.
- Reads stay. Suspend, unsuspend and signing-key rotation stay: they are operations, not settings.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `rbac-admin-api`: one added requirement.
- `ui-routing`: one added requirement.

## Impact

- **Code:** `src/protocol/http/admin/`, `src/protocol/web/admin/realms.rs`, the load-test seeder.
- **API:** the four refused operations leave `docs/api/openapi.json` and the generated SDK admin clients.
