## ADDED Requirements

### Requirement: A mapped user ID is never replaced
When a provider's settings name the claim or attribute that holds the user ID (`sub` in `claim_mappings`, `external_sub` in `attribute_map`), and neither the ID token, a userinfo answer nor the assertion holds it, the server SHALL refuse the sign-in. It SHALL NOT use the provider's own user ID instead, because that value can be the mapped ID of another person. A claim with the value `null` and an attribute without a value SHALL count as missing. The login page SHALL say that the provider did not send the user ID and that an administrator can help. The audit event SHALL have the reason `user_id`, and the server log SHALL name the missing claim or attribute.

#### Scenario: The ID token lacks the mapped claim
- **WHEN** `sub` is mapped to `employee`, the provider has no `userinfo_endpoint`, and an ID token with `sub: "e-7"` and no `employee` arrives
- **THEN** nobody is signed in and no account is made, also when an account is linked to `e-7`
- **AND** the login page shows the message, and the server log names `employee`

#### Scenario: The assertion lacks the mapped attribute
- **WHEN** `external_sub` is mapped to `uid` and an assertion with a `NameID` and no `uid` arrives
- **THEN** nobody is signed in, and the `saml_login_failed` event has the reason `user_id`

## MODIFIED Requirements

### Requirement: Userinfo fills in what the ID token leaves out
If a provider of type `oidc` or `google` has a `userinfo_endpoint` and its ID token lacks the claim for the address, for its verification or for the name (`email`, `email_verified`, `name`, or the claims that `claim_mappings` names instead), or another claim that `claim_mappings` names, Hearth SHALL ask that endpoint with the access token. An answer SHALL NOT replace a claim of the ID token. An answer whose `sub` differs from the ID token's, or is absent, SHALL NOT be used. If the endpoint fails, or its answer is not used, the sign-in SHALL be refused if the address, or the claim that `claim_mappings` names for `email` or `sub`, is still missing. Otherwise it SHALL go on with the ID token alone and the server log SHALL hold a warning. The address SHALL count as verified only if the answer that says so names the same address, also when the claims are mapped.

#### Scenario: The address comes only from userinfo
- **WHEN** the ID token holds no `email` and the userinfo answer for the same `sub` holds one
- **THEN** the sign-in uses that address

#### Scenario: Userinfo of another user
- **WHEN** the userinfo answer names another `sub`
- **THEN** nothing of the answer is used

#### Scenario: Userinfo fails and the address is missing
- **WHEN** the ID token holds no address and the userinfo endpoint answers `503`
- **THEN** the sign-in is refused with the reason `provider_error`, and no account is made

#### Scenario: Another address in userinfo
- **WHEN** the ID token and the userinfo answer name different addresses, and userinfo calls its own verified
- **THEN** the address of the ID token is used and counts as unverified

### Requirement: A failed sign-in names its cause to the administrator
If a check of a provider's ID token or a call to the provider fails, the audit event SHALL hold a reason that names the failed check, and the server log SHALL hold the detail, such as the expected and the received issuer, or the error that the provider's token endpoint answered. For a SAML provider, the audit event SHALL name the failed check, and the log SHALL name it when a check of the assertion fails (a replay is only in the audit event). Another refused return SHALL have a reason that names its kind: `denied`, `provider_refused`, `user_id`, `browser`, `parse`, `realm_suspended`, `rejected`, `link` or `session`. The page that the user sees SHALL NOT hold the detail. Neither log SHALL hold a token, a code or a secret.

#### Scenario: A wrong client secret
- **WHEN** the provider's token endpoint answers `401` with `invalid_client`
- **THEN** the audit event has the reason `provider_error`
- **AND** the server log names the status and `invalid_client`

#### Scenario: Another issuer
- **WHEN** the ID token's issuer is not the configured one
- **THEN** the audit event has the reason `issuer`
- **AND** the server log names both issuers
