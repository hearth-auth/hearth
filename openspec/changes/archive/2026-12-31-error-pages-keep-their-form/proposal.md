## Why

After a wrong password, code or registration, the page showed its form again without the hidden token, so the next try was refused even with the right input. When the server was too busy to check a password, its "Try again" button sent an incomplete form.

## What Changes

- Every sign-in, code, set-up and registration page that shows its form again after an error can be sent again.
- The page of a required TOTP set-up shows the code field again after a wrong code, with a link to start again.
- The overload page links back to the page the user came from, with the same realm and target.
- An overloaded server no longer uses up the ticket that links an outside sign-in.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `ui-routing`: how a hosted page goes on after an error.

## Impact

- **Code:** the hosted sign-in, second-factor, registration and link pages.
