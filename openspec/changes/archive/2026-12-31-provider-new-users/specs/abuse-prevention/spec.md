## ADDED Requirements

### Requirement: The registration policy covers external sign-in
A first sign-in through an external provider (OIDC, GitHub, Apple or SAML) SHALL create an account only when the realm's `auth.registration` policy admits the person, or when the provider sets `realms.<name>.federation.providers.<idp>.allow_new_users: true`. `allow_new_users` SHALL default to `false`.

- `open` SHALL admit everybody. `domain_restricted` SHALL admit only an account whose address is in `allowed_domains`. `invite_only` and `disabled` SHALL admit nobody.
- An account under a synthetic `…@fed.<idp>.local` address SHALL NOT match a domain in `allowed_domains`.
- A refused sign-in SHALL answer `403` and SHALL create no account, no link and no session. Its page SHALL be the same whether an account has the asserted address or not. The server's log SHALL name the reason and the setting that would change it.
- For an address that the provider did not mark as verified, the answer SHALL be the same whether an account has that address, had it until a recent deletion, or never had it, and SHALL create no second account for an address that is taken. That SHALL also hold when the same person signs in again.
- A linked account that still waits for verification SHALL get a new verification mail and no session.
- Each server SHALL send at most three mails an hour to one address for provider sign-ins. Addresses that the provider did not verify SHALL be counted together with registration, addresses that it verified on their own. The page SHALL be the same when no mail is sent.
- When the mail of a provider sign-in activates an account whose address was never verified, every password, passkey, second factor, session and provider link set before SHALL be removed in the same write. Only the external identity of that sign-in SHALL stay linked, and only when the mail was opened in the browser of the sign-in. A password, one-time code or provider link stored during the activation SHALL go too, and an account that is disabled meanwhile SHALL stay disabled. The audit log SHALL name what was removed.
- When a provider that verified the address sends a waiting account a mail, every verification, magic and password link mailed to that account before SHALL stop working.
- `link_existing_accounts: confirm` SHALL treat an account that was never active and whose address was never verified like `auto`: Hearth asks for no password and sends a mail to the address.
- An account SHALL be linked to at most one external identity of a provider. While the account waits and its address was never verified, a new link to the same provider SHALL remove the earlier one in the same write. For any other account, a second identity of the provider SHALL be refused.
- A user whose account is already linked to the provider SHALL sign in whatever the policy and `allow_new_users` say.
- `allow_new_users` SHALL NOT lift the realm's user quota, network policy or MFA rules.

- At start and at a reload, the server SHALL log a warning that names each provider without `allow_new_users` in a realm whose policy is `invite_only` or `disabled`.

#### Scenario: Registration is closed
- **WHEN** somebody without an account signs in through a provider without `allow_new_users`, in a realm without an `auth.registration` block
- **THEN** the answer is `403`, and the realm has no new user

#### Scenario: An unverified address that is taken
- **WHEN** the policy admits the address, the provider does not mark it as verified, and an account already has it
- **THEN** the answer is the "check your email" page that a free address gets, and the realm has no new user

#### Scenario: Somebody else registered the address first
- **WHEN** a stranger registered an address with a password and never verified it, and the owner then signs in through a provider that verified the address, with `link_existing_accounts` at `confirm` or `auto`, and opens the mailed link
- **THEN** the account belongs to the owner, and the stranger's password, sessions and provider links no longer work

#### Scenario: A company provider brings in its staff
- **WHEN** somebody without an account signs in through a provider with `allow_new_users: true`, while registration is closed
- **THEN** the account is created and the sign-in completes

#### Scenario: An address outside the allowed domains
- **WHEN** the policy is `domain_restricted`, and the provider asserts an address in another domain or no address
- **THEN** the answer is `403`, and the realm has no new user

### Requirement: An account without a sign-in method is linked through its address
With `link_existing_accounts: confirm`, an active account that has no password, no TOTP and no passkey SHALL be linked to an external identity only after the person opens a link that Hearth mails to the account's own address, or signs in to the account another way in the same browser.

- The link SHALL count only in the browser that made the external sign-in, for at most 10 minutes, and once.
- Opening the link SHALL link nothing by itself: the person confirms on a page.
- A stored passkey SHALL count whatever `mfa_methods` says.
- The link SHALL stop working when the account gets a password or passkey, or its address changes, or it is no longer active.
- Neither the mailed link alone nor the browser alone SHALL link the account.

#### Scenario: An invited person uses the company provider
- **WHEN** an invited person without a password signs in through a provider that verified the invited address, opens the mailed link in the same browser and confirms
- **THEN** the external identity is linked to the invited account, and the sign-in completes

#### Scenario: The link is opened somewhere else
- **WHEN** the mailed link is opened in a browser that did not make the external sign-in
- **THEN** the answer is `400`, and nothing is linked
