## ADDED Requirements

### Requirement: A role is assigned only where its kind allows
Every role SHALL have a `scope_kind`: `realm`, `organization` or `any`. Hearth SHALL refuse a new realm-scoped assignment of a role of kind `organization`, and a new organization-scoped assignment of a role of kind `realm`, for users and for groups. An extra organization role is an organization-scoped assignment. The check SHALL apply to every way of making an assignment: the admin API, the console, a user import and `hearth.yaml`. A restore SHALL keep the assignments of the archive as they are, and assignments made before this rule SHALL stay valid. The check of `hearth.yaml` SHALL refuse a seed user with a role of kind `organization`. The kind of a parent role SHALL NOT count.

#### Scenario: A realm role for one organization
- **WHEN** an admin assigns a role of kind `realm` with an `org_id`
- **THEN** the request is refused with `400` and no assignment is made

#### Scenario: An organization role for the whole realm
- **WHEN** an admin assigns `org.owner` without an `org_id`
- **THEN** the request is refused with `400` and no assignment is made

#### Scenario: A role of kind any
- **WHEN** an admin assigns a role of kind `any`, with or without an `org_id`
- **THEN** the assignment is made
