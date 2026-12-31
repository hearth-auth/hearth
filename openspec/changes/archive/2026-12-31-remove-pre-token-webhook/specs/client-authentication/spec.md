## MODIFIED Requirements

### Requirement: Issued fields name the client by its issued client_id
Every field Hearth issues that names a client SHALL carry the same issued `client_id`: an ID token's `aud` and `azp` (OIDC Core §2), an access token's `client_id` claim (RFC 9068 §2.2), the introspection response's `client_id` (RFC 7662 §2.2), a back-channel logout token's `aud`, and an exchanged token's `act.sub` (RFC 8693 §4.1). Hearth SHALL parse these back only in that form: in the first-party gate, the non-interactive `/authorize` client match, and revocation and introspection ownership. The one exception SHALL be the `sub` of a sessionless client token (`client_credentials`, JWT-bearer), which stays in Hearth's subject namespace (`client_<uuid>`; a user's `sub` is the bare UUID), so a client subject is never read as a user.

#### Scenario: The ID token names the client
- **WHEN** a client completes an authorization code flow
- **THEN** the ID token's `aud` and `azp` equal the `client_id` registration returned

#### Scenario: A client credentials token
- **WHEN** a client obtains a token with the `client_credentials` grant
- **THEN** the token's `sub` is `client_<uuid>`
- **AND** its `client_id` claim is the bare UUID
