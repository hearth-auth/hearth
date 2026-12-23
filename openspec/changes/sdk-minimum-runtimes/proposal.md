## Why

The Python package accepted Python 3.10 and could not be imported there. The guides named Node.js 18, where token verification and PKCE fail because there is no global `crypto`. The Next.js range allowed releases in which middleware can be bypassed.

## What Changes

- **BREAKING:** the lowest supported versions are Python 3.11, Node.js 20, and Next.js 14.2.25 or 15.2.3. The package metadata states them, and CI runs each unit suite on the lowest Python and Node.js version.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: lowest runtime versions.

## Impact

- **Python 3.10:** pip refuses the package. Before, the import failed.
- **Node.js 18:** npm prints an engine warning.
- **Next.js below the range:** npm reports a peer conflict. Update Next.js.
