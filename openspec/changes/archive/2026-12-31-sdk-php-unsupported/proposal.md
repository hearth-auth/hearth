## Why

Hearth launches with three SDKs. The PHP SDK does not follow the current contract, has no tagged release on Packagist, and gets no work before the launch. The guides offer it as supported.

## What Changes

- **BREAKING:** PHP leaves the set of supported SDKs. The release run cuts no `sdk-php-v*` tag.
- README, guides and the docs site no longer offer PHP, and say that it is not supported.
- The source stays in `sdks/php` with a notice, and its CI job stays, so that the code still builds when work on it starts again.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: the supported SDK set. When this change is archived, PHP also leaves the purpose line and the per-SDK tables.

## Impact

- **Users of `hearth-auth/php-sdk`:** no updates. Use an OpenID Connect library.
