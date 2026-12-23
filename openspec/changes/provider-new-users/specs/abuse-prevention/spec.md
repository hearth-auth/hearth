## ADDED Requirements

### Requirement: The registration policy covers external sign-in
A first sign-in through an external provider (OIDC, GitHub, Apple or SAML) SHALL create an account only when the realm's `auth.registration` policy admits the person, or when the provider sets `realms.<name>.federation.providers.<idp>.allow_new_users: true`. `allow_new_users` SHALL default to `false`.

- `open` SHALL admit everybody. `domain_restricted` SHALL admit only an account whose address is in `allowed_domains`. `invite_only` and `disabled` SHALL admit nobody.
- An account under a synthetic `…@fed.<idp>.local` address SHALL NOT match a domain in `allowed_domains`.
- A refused sign-in SHALL answer `403` and SHALL create no account, no link and no session. Its page SHALL be the same whether an account has the asserted address or not. The server's log SHALL name the reason and the setting that would change it.
- For an address that the provider did not mark as verified, the answer SHALL be the same whether an account has that address, had it until a recent deletion, or never had it, and SHALL create no second account for an address that is taken.
- A user whose account is already linked to the provider SHALL sign in whatever the policy and `allow_new_users` say.
- `allow_new_users` SHALL NOT lift the realm's user quota, network policy or MFA rules.

#### Scenario: Registration is closed
- **WHEN** somebody without an account signs in through a provider without `allow_new_users`, in a realm without an `auth.registration` block
- **THEN** the answer is `403`, and the realm has no new user

#### Scenario: An unverified address that is taken
- **WHEN** the policy admits the address, the provider does not mark it as verified, and an account already has it
- **THEN** the answer is the "check your email" page that a free address gets, and the realm has no new user

#### Scenario: A company provider brings in its staff
- **WHEN** somebody without an account signs in through a provider with `allow_new_users: true`, while registration is closed
- **THEN** the account is created and the sign-in completes

#### Scenario: An address outside the allowed domains
- **WHEN** the policy is `domain_restricted`, and the provider asserts an address in another domain or no address
- **THEN** the answer is `403`, and the realm has no new user
