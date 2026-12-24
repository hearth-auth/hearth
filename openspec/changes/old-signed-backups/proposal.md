## Why

A restore wrote the parsed manifest again to check its signature. A manifest member that is newer than the archive then appeared in the checked bytes, so an archive that 4.18.7 or an earlier release had signed was refused as "modified after signing".

## What Changes

- The signature is checked against the manifest text in the archive, without the signature itself and without whitespace.
- A member that somebody adds to a signed manifest is refused, also one that this release does not know. Such a member was ignored before.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: which bytes the signature of a backup covers.

## Impact

No new configuration and no new archive format. The signature of a new archive covers the same bytes as before.
