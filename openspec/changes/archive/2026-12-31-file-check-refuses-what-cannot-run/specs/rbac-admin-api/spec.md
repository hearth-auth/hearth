## ADDED Requirements

### Requirement: The check refuses what the server cannot run
`hearth config validate`, the start and the reload SHALL use the same check. It SHALL refuse a file in which one key is written twice in one block, a realm has both `applications` and `oauth_clients`, an identity provider has an unknown type or lacks a value that it needs, `server.bind_address` is not an IP address, `server.default_realm` is not a realm of the file, `security.dpop_nonce_secret` is neither `auto` nor a usable 32-byte key, `security.key_encryption_key` is not a usable 32-byte key, or `email.transport` is `mailcatcher` outside the development mode. It SHALL refuse the provider type `microsoft`, and an endpoint of Microsoft that serves every tenant. It SHALL refuse a provider with an empty `client_id` or an endpoint that is no `http` or `https` URL, a group without a name or with the slug of another group, and a seed user whose address, name, password or role Hearth would refuse.

A file that passes the check SHALL be one that an empty store takes completely. What only the stored data can refuse, such as a role of the same name that was made by hand, SHALL be reported as a failure of the start or reload.

#### Scenario: A file that applying would refuse
- **WHEN** a file declares a role with the name `a b` and a new realm
- **THEN** the check, the start and the reload refuse it, and the new realm is not created

#### Scenario: A realm is written twice
- **WHEN** a file holds two `acme` realms
- **THEN** the check fails and names the repeated entry

#### Scenario: Two names for the applications
- **WHEN** a realm has both `applications` and `oauth_clients`
- **THEN** the check fails, and no application is archived

#### Scenario: A provider without a client id
- **WHEN** a realm declares `{ type: google }` without `client_id`
- **THEN** the check fails and names the provider and the key
