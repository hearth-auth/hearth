## Why

Wrong passwords and wrong authenticator codes leave an audit event. A refused passkey, sign-in link or e-mail code, and a sign-in that the realm's network policy refuses, do not. An operator who follows an attack in the audit log sees only part of it. The event of a known account also lacks the client's address, and `session_created` does not say how the user signed in.

## What Changes

- Every refused sign-in on Hearth's own pages and API writes `login_failed` with its method, its reason and the client's address.
- `session_created` holds the sign-in method and the second factor.
- A server records at most 600 failed sign-ins of a realm in 10 minutes. Further ones are counted, and the next recorded event holds their number. Without a limit, a stranger could fill the disk through these events.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: new requirements for the record of failed sign-ins and its limit.

## Impact

Webhooks that subscribe to `security.login_failed` receive the new events, and at most as many as the audit log records.
