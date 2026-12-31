## ADDED Requirements

### Requirement: Only a full administrator rotates a signing key
`POST /admin/realms/{id}/rotate-signing-key` SHALL require `hearth.admin`, because a rotation can sign out everyone in the realm. A sub-admin SHALL get `403`, with or without a grace period, and the keys SHALL stay as they are.

#### Scenario: A sub-admin for realm settings
- **WHEN** a caller holding only `hearth.realm.admin` rotates the signing key of the own realm
- **THEN** the response is `403`, and every token of the realm stays valid
