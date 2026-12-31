## MODIFIED Requirements

### Requirement: Each realm has at most one RSA ID-token key
The RSA ID-token key SHALL be per realm, RSA-3072, used with RSASSA-PKCS1-v1_5 SHA-256. A stored RSA key with a modulus under 2048 bits SHALL be refused on load. The key SHALL be created the first time a client in the realm selects `RS256`, at registration, update or import; issuance provisions it as a fallback. Concurrent provisioning SHALL converge on one key. A realm with no `RS256` client SHALL have no RSA key.

#### Scenario: The first RS256 client creates the key
- **WHEN** the first client in a realm registers with `id_token_signed_response_alg: RS256`
- **THEN** the realm gets an RSA-3072 ID-token key

#### Scenario: Concurrent provisioning
- **WHEN** two RS256 clients in one realm with no RSA key register at the same time
- **THEN** the realm ends with exactly one RSA key
