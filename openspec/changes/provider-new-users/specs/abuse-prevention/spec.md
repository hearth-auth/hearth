## ADDED Requirements

### Requirement: The registration policy covers external sign-in
A first sign-in through an external provider (OIDC, GitHub, Apple or SAML) SHALL create an account only when the realm's `auth.registration` policy admits the person, or when the provider sets `realms.<name>.federation.providers.<idp>.allow_new_users: true`. `allow_new_users` SHALL default to `false`.

- `open` SHALL admit everybody. `domain_restricted` SHALL admit only an account whose address is in `allowed_domains`. `invite_only` and `disabled` SHALL admit nobody.
- An account under a synthetic `…@fed.<idp>.local` address SHALL NOT match a domain in `allowed_domains`.
- A refused sign-in SHALL answer `403` with a page that says to ask an administrator, and SHALL create no account, no link and no session.
- A user whose account is already linked to the provider SHALL sign in whatever the policy and `allow_new_users` say.
- `allow_new_users` SHALL NOT lift the realm's user quota, network policy or MFA rules.

#### Scenario: Registration is closed
- **WHEN** somebody without an account signs in through a provider without `allow_new_users`, in a realm without an `auth.registration` block
- **THEN** the answer is `403`, and the realm has no new user

#### Scenario: A company provider brings in its staff
- **WHEN** somebody without an account signs in through a provider with `allow_new_users: true`, while registration is closed
- **THEN** the account is created and the sign-in completes

#### Scenario: An address outside the allowed domains
- **WHEN** the policy is `domain_restricted`, and the provider asserts an address in another domain or no address
- **THEN** the answer is `403`, and the realm has no new user
