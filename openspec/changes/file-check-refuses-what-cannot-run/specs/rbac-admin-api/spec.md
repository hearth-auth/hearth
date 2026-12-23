## ADDED Requirements

### Requirement: The check refuses what the server cannot run
`hearth config validate`, the start and the reload SHALL use the same check. It SHALL refuse a file in which a name is written twice at one place, a realm has both `applications` and `oauth_clients`, an identity provider has an unknown type or lacks a value that it needs, `server.bind_address` is not an IP address, `server.default_realm` is not a realm of the file, `security.dpop_nonce_secret` or `security.key_encryption_key` is not a usable 32-byte key, or `email.transport` is `mailcatcher` outside the development mode. It SHALL refuse the provider type `microsoft`, which accepts every tenant.

#### Scenario: A realm is written twice
- **WHEN** a file holds two `acme` realms
- **THEN** the check fails and names the repeated entry

#### Scenario: Two names for the applications
- **WHEN** a realm has both `applications` and `oauth_clients`
- **THEN** the check fails, and no application is archived

#### Scenario: A provider without a client id
- **WHEN** a realm declares `{ type: google }` without `client_id`
- **THEN** the check fails and names the provider and the key
