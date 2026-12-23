## Why

An id goes into the path of an admin call. HTTP libraries resolve `.` and `..` in a path, so such an id sends the call to another admin route. `sdk-support-contract` does not say what an SDK must do with it.

## What Changes

- The admin clients of the TypeScript, Python and Go SDKs refuse an empty id, `.` and `..`, before they send anything.
- The contract says that `updateClient` sends the words that `PATCH /admin/applications/{id}` reads.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: path values of admin calls, and the enum words of a client update.

## Impact

- **Code:** the hand-written admin clients of the three SDKs.
