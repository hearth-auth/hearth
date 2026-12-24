## Why

A linked provider is a sign-in method. Hearth mails the user when an outside sign-in is unlinked and when any other method is added, but not when an outside sign-in is linked.

## What Changes

- The user gets a mail when an outside sign-in is linked to an existing account, on every path that links one.
- An account that the sign-in creates gets no such mail, and neither does one that still waits for its first verification.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `mfa-policy`: the mail about a new link.

## Impact

- **Code:** the end of a provider sign-in, the page that confirms a link, the e-mail service.
- **Audit:** a mail that fails is recorded as `sign_in_notice_failed`, as for the other changes.
