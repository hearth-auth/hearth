## Why

E-mail codes do not satisfy MFA. A realm that allows only e-mail codes could still get a requirement that nobody can meet: from `webauthn_required`, from a role, from an application, or from an organization while the server runs. The users concerned could then not sign in.

## What Changes

- **BREAKING:** a requirement that no method in the realm's `mfa_methods` can meet is refused when it is set: in `hearth.yaml` by `hearth config validate`, start and reload, and for organizations and applications with `400` by the admin API and the console.
- A stored requirement of an organization or application stays when `mfa_methods` gets shorter later. The start logs one warning per realm that names them.
- The sign-in rule does not change.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `mfa-policy`: a requirement that nobody can meet.

## Impact

- **Code:** the MFA policy module, the validation of `hearth.yaml`, the writes of organizations and applications, the organization pages of the console, the startup warnings.
