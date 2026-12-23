## Why

A realm decides who may create an account with `auth.registration`, which is closed by default. A first sign-in through an external provider creates an account too, so it has to follow the same decision. A company's own provider still needs a way to bring in its staff while registration stays closed.

## What Changes

- **BREAKING**: a first sign-in through an OIDC, GitHub, Apple or SAML provider creates an account only if the realm's registration policy admits the person.
- Each provider in `hearth.yaml` gets `allow_new_users` (default `false`). With `true`, its new users are admitted whatever the policy says.
- A refused person sees a page that says what to do without saying whether an account exists. The log names the setting that would change it.

- An account without a password or passkey is linked to a provider through a link that Hearth mails to the account.
- At start, a warning names the providers that sign in existing users only.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: the registration policy covers external providers.

## Impact

- **Code:** `src/identity/engine/users.rs`, `src/protocol/web/federation.rs`, `src/config/`.
- **Operators:** a realm that relies on accounts being created at the first sign-in sets `allow_new_users: true` on that provider, or opens registration. Existing users are not affected.
