## ADDED Requirements

### Requirement: Userinfo fills in what the ID token leaves out
If a provider of type `oidc` or `google` has a `userinfo_endpoint` and its ID token lacks the claim for the address, for its verification or for the name (`email`, `email_verified`, `name`, or the claims that `claim_mappings` names instead), or another claim that `claim_mappings` names, Hearth SHALL ask that endpoint with the access token. An answer SHALL NOT replace a claim of the ID token. An answer whose `sub` differs from the ID token's, or is absent, SHALL NOT be used. If the endpoint fails, or its answer is not used, the sign-in SHALL be refused if the address, or the claim that `claim_mappings` names for `email` or `sub`, is still missing. Otherwise it SHALL go on with the ID token alone and the server log SHALL hold a warning. If such a provider has `sub` mapped to a claim that neither the ID token nor the userinfo answer holds, the sign-in SHALL be refused. The address SHALL count as verified only if the answer that says so names the same address, also when the claims are mapped.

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

### Requirement: Standard asymmetric signatures are accepted
Hearth SHALL accept ID tokens signed with `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512` or `EdDSA`, with a key from the provider's key set that fits the algorithm. It SHALL refuse `none` and algorithms with a shared secret.

#### Scenario: An ES256 token
- **WHEN** the ID token is signed with `ES256` by a P-256 key in the key set
- **THEN** the signature is accepted

#### Scenario: An algorithm with a shared secret
- **WHEN** the ID token's header names `HS256`
- **THEN** the sign-in is refused with the reason `algorithm`

### Requirement: A failed sign-in names its cause to the administrator
If a check of a provider's ID token or a call to the provider fails, the audit event SHALL hold a reason that names the failed check, and the server log SHALL hold the detail, such as the expected and the received issuer, or the error that the provider's token endpoint answered. For a SAML provider, the audit event SHALL name the failed check, and the log SHALL name it when a check of the assertion fails (a replay is only in the audit event). Another refused return SHALL have a reason that names its kind: `denied`, `provider_refused`, `browser`, `parse`, `realm_suspended`, `rejected`, `link` or `session`. The page that the user sees SHALL NOT hold the detail. Neither log SHALL hold a token, a code or a secret.

#### Scenario: A wrong client secret
- **WHEN** the provider's token endpoint answers `401` with `invalid_client`
- **THEN** the audit event has the reason `provider_error`
- **AND** the server log names the status and `invalid_client`

#### Scenario: Another issuer
- **WHEN** the ID token's issuer is not the configured one
- **THEN** the audit event has the reason `issuer`
- **AND** the server log names both issuers

### Requirement: Provider settings that do nothing give a warning
`hearth config validate`, the start and a reload SHALL warn about a key of the other protocol (a SAML key on an OIDC provider, or the reverse), `claim_mappings` on `github` and `apple`, `slo_url`, a mapped field that Hearth does not know, a `leeway_seconds` above the limit, and a `token_endpoint`, `userinfo_endpoint` or `jwks_uri` that begins with `http://`, or that names `localhost` or an IP address that Hearth would refuse to call. Hearth SHALL NOT look up host names for this. A warning SHALL NOT stop the start.

#### Scenario: A single-logout address
- **WHEN** a SAML provider sets `slo_url`
- **THEN** `hearth config validate` succeeds and says that the address has no effect
