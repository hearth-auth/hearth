## MODIFIED Requirements

### Requirement: Claim profiles shape tokens with declarative mappings
A realm SHALL shape its tokens only through `realms.<id>.claims.mappings`, a list of declarative mappings. No expression language and no scripting SHALL be available. Each mapping names a target `claim`, a `source`, the targets it emits to (`include_in_access_token`, `include_in_id_token`, `include_in_userinfo`) and its release gates. The sources are:

| `source` | Value |
|---|---|
| `roles_from_assignments` | the user's role names |
| `groups_from_memberships` | the user's group names |
| `effective_permissions` | the effective permission set |
| `org_context` | the current organization context |
| `canonical_user_field` (with `field`) | a canonical user field |
| `user_attribute` (with `attribute`) | a key of the user's attribute map |
| `role_subset` (with `prefix`) | the user's role names that start with the prefix |
| `constant` (with `value`) | a fixed JSON value |
| `omit` | nothing: the claim is suppressed |

A claim whose winning mapping is `omit` SHALL be absent from the output. It SHALL NOT be emitted as `null` or as an empty value. A realm with no `claims:` block SHALL use the default profile.

A mapping SHALL NOT state a role or a group that the user does not hold. For the claim `roles` Hearth SHALL accept only the sources `roles_from_assignments`, `role_subset` and `omit`, and for the claim `groups` only `groups_from_memberships` and `omit`. It SHALL refuse a file with another source for one of them, and the error SHALL name the realm, the claim and the allowed sources.

#### Scenario: Suppressing a default claim
- **WHEN** a realm declares `{ claim: groups, source: { source: omit } }`
- **THEN** its tokens carry no `groups` key

#### Scenario: A constant claim
- **WHEN** a realm declares `{ claim: tier, source: { source: constant, value: gold }, first_party_only: true }`
- **THEN** a first-party client's access token carries `"tier": "gold"` at the top level

#### Scenario: A constant as a role
- **WHEN** a realm maps `{ claim: roles, source: { source: constant, value: admin } }`
- **THEN** Hearth refuses the file and names the realm, the claim `roles` and the allowed sources

### Requirement: Mappings are evaluated per claim and token target with fallback
For each claim name `C` and each target `T` (`access_token`, `id_token`, `userinfo`), the server SHALL:

1. collect every mapping that targets `C` and includes `T`, in declaration order: the built-in defaults first, then the realm's YAML mappings;
2. walk that list from the last-declared mapping to the first;
3. emit `C` in `T` from the first mapping whose release gates all pass for the current client and granted scopes;
4. omit `C` from `T` when no mapping's gates pass.

When a YAML mapping's gates fail, evaluation SHALL fall back to the default mapping for the same claim. It SHALL NOT suppress the claim. Each target SHALL be evaluated independently, so a claim may come from different mappings in different targets.

#### Scenario: A per-client override with fallback
- **WHEN** a realm maps `{ claim: roles, source: { source: role_subset, prefix: "customer." }, allowed_clients: [customer-portal] }`
- **THEN** the `customer-portal` client receives the filtered `roles`, every other first-party client receives the default `roles`, and third-party clients receive no `roles`

#### Scenario: An override that leaves out a target
- **WHEN** a realm overrides `email` with `include_in_userinfo: false`
- **THEN** `/userinfo` still returns `email` from the default mapping when the `email` scope is granted
