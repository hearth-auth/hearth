## Why

A realm says which ways to sign in it allows, but several pages did not follow it. The sign-in page showed a password form in a realm without passwords, a mailed link lost the application that the person came from, and an invitation to a passkey realm asked for a password. A failed or expired sign-in often ended on a bare error or on the page of another realm. The account pages offered methods that the realm had withdrawn, and some pages of the console showed numbers and settings that were not current.

## What Changes

- The sign-in, registration, forgot-password and account pages offer what the realm allows, and nothing else.
- A mailed sign-in link leads back to the application. The API and the SDKs take a `return_to`.
- In a realm without passwords, registration, an invitation and the administrator's mail ask for no password. A realm of passkeys leads to the set-up of a passkey.
- A person who holds an authenticator app and a passkey chooses between them.
- A provider sign-in that fails returns to the realm's login page, also for SAML, and keeps the application. A wrong password on the confirm page can be tried again.
- `prompt=login` and `max_age` reach the provider, and `auth_time` is the time that the provider states.
- An address that Hearth made up for a user is in no token and on no account page.
- Security keys that sign with a certificate can register where a realm demands an attestation.
- **BREAKING:** a server does not start when a file in `email.templates_dir` cannot be rendered. `hearth config validate` finds it before.
- `security.rate_limiting.registration_per_hour` sets the limit of registrations from one source address.
- **BREAKING:** a password change that Hearth demands refuses the current password.
- **BREAKING:** an attribute of `type: enum` without `enum_values` stops the start, and the user export refuses an unknown `format`.
- **BREAKING:** only `hearth.admin` rotates the signing key of a realm.
- **BREAKING:** the ID token of a provider sign-in has no `auth_time` when the provider states none.
- The console shows full counts on the abuse page, the claim mappings in use, and finds audit events by agent and by tool.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `ui-routing`: the sign-in page, the start page, the realm of a page.
- `password-email`: return targets, realms without passwords, dead links, own templates, lifetimes.
- `mfa-policy`: the choice of the second factor, account pages, recovery and e-mail codes, the product name, the verification link.
- `credential-hashing`: a demanded new password, a missing pepper.
- `abuse-prevention`: registration, the abuse page, attestation, reserved addresses, remote logos, the browser binding of SAML.
- `provider-sign-in`: failed sign-ins, confirming a link, a demanded new sign-in, users without an address.
- `oidc-provider`: `auth_time` of a provider sign-in.
- `saml-sp-profile`: the answer to a browser when no origin is configured.
- `custom-permissions`: the claims page of a realm.
- `delegated-authorization`: audit search by agent and by tool.

Requirements that belong to changes which are still active are edited there: `sign-in-method-changes`, `sign-out-ends-apps`, `atomic-credential-writes`, `saml-refusal-reasons`, `saml-signed-requests-and-portal` and `fix-spec-drift-defects`.

## Impact

- **Code:** `src/protocol/web/`, `src/identity/`, `src/config/`, `src/audit/`, the four SDKs.
- **Operators:** run `hearth config validate` before the update if `email.templates_dir` is set. Behind a proxy, set `server.trusted_proxies`, or all registrations share one count.
- **Integrators:** an application must not need `email` or `auth_time` in the ID token of a user who signs in through a provider.
