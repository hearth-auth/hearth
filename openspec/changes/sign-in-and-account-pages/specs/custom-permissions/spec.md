## MODIFIED Requirements

### Requirement: The realm claims page lists the realm's mappings
`/ui/admin/realms/{realm}/claims` SHALL show, read-only, the claim mappings that apply to tokens of the realm now: those that the realm's `hearth.yaml` declares, as of the last start or reload, and the built-in ones, marked as built-in. For each mapping it SHALL show the target claim, the source, the access-token, ID-token and UserInfo flags, `first_party_only` and `required_scopes`. A realm with no `claims:` block SHALL show the built-in mappings only.

#### Scenario: A realm with one mapping
- **WHEN** a realm declares `{ claim: department, source: user_attribute, attribute: dept }`
- **THEN** the claims page lists `department` with its source and its `first_party_only` value, and the built-in mappings

#### Scenario: After a reload
- **WHEN** a mapping is added to `hearth.yaml` and the file is reloaded
- **THEN** the claims page lists it without a restart
