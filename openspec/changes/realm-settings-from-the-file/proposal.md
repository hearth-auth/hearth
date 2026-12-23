## Why

A realm setting could be changed in two places: `hearth.yaml`, and the admin API or the console. The next start or reload put the file's value back, so a change made through the API was lost without a message. `hearth.yaml` is now the only home of a setting.

## What Changes

- **BREAKING:** the admin API and the console refuse each write of a realm setting with `405`, and the answer names `hearth.yaml`. One write stays for now: `PUT /ui/admin/api/realms/{realm}/audit/config` can still store a retention. It counts only where the file has no `audit.retention_days`, and a change of its own removes it.
- **BREAKING:** the console's config editor no longer writes the file. It checks a copy, compares it and offers it as a download, with literal secrets hidden. The check names the realms that the file would archive.
- `hearth config reload` checks the file first, and exits with an error when the file does not pass.
- **BREAKING:** organizations leave the file. They are data: the admin API, the console and SCIM manage them, and those that exist stay.
- The setup wizard no longer creates a realm. It shows how to declare one in `hearth.yaml`.
- Reads stay. Suspend, unsuspend and signing-key rotation stay: they are operations, not settings.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `mfa-policy`: one added requirement, for `auth.mfa_required_roles`.
- `rbac-admin-api`: two added requirements.
- `ui-routing`: three added requirements.

## Impact

- **Code:** `src/protocol/http/admin/`, `src/protocol/web/admin/realms.rs`, the load-test seeder.
- **API:** the four refused operations leave `docs/api/openapi.json` and the generated SDK admin clients.
