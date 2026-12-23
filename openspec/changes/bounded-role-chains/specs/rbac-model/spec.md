## MODIFIED Requirements

### Requirement: Roles compose through parent roles
A role MAY include one or more parent roles. A role's effective permission set SHALL be the union of its own permissions and the effective permission sets of its parents. Hearth SHALL reject a parent chain that forms a cycle with a `CycleDetected` error. A parent chain SHALL be at most 10 hops deep; a write that makes a deeper chain SHALL be rejected with a `DepthExceeded` error. The write SHALL count the longest way through the changed role, the roles above it and the roles below it, through the API and from `hearth.yaml` alike. A role in an existing chain that is already deeper MAY change its parents when the way above it does not get longer. A parent named more than once SHALL be stored once. Duplicate permissions reached through several parents SHALL appear once.

#### Scenario: Transitive composition
- **WHEN** role `A` has parent `B` and `B` has parent `C`, and a user holds `A`
- **THEN** the user's permissions include every permission of `A`, `B` and `C`

#### Scenario: Multiple parents
- **WHEN** a role has two parents that both grant `docs.view`
- **THEN** the resolved set holds the union of both parents' permissions, with `docs.view` once

#### Scenario: Role cycle
- **WHEN** an admin makes `B` a parent of `A` while `A` is already a parent of `B`
- **THEN** the write is rejected with `CycleDetected`

#### Scenario: Role chain too deep
- **WHEN** a parent chain 11 roles deep is resolved
- **THEN** the operation fails with `DepthExceeded`

#### Scenario: A write would make a chain too deep
- **WHEN** an admin gives a role a parent, and the longest chain through that role would then be more than 10 hops deep
- **THEN** the write is rejected with `DepthExceeded`, and every holder's permissions still resolve

#### Scenario: A file role would make a chain too deep
- **WHEN** a reload of `hearth.yaml` gives a role a parent that would make such a chain with roles created through the API
- **THEN** that role keeps its earlier definition, and the log names the role and the reason

#### Scenario: An old chain that is too deep
- **WHEN** an admin replaces a parent in an existing chain of 15 roles with a parent that has a shorter chain above it
- **THEN** the write is accepted

### Requirement: Groups nest and resolve transitively
A group MAY contain users, other groups, or both. Membership SHALL resolve transitively: when user U is a member of group A and group A is a member of group B, U is a member of B for resolution. Hearth SHALL detect group cycles and reject them with a `CycleDetected` error. Group nesting SHALL be at most 10 hops deep. A write that nests a group SHALL count the longest way through both groups, and resolution SHALL count the shortest, so every nesting that a write accepts resolves. A user SHALL belong transitively to at most 1000 groups. Exceeding the depth or the breadth bound SHALL fail with the corresponding error (`DepthExceeded` or `BreadthExceeded`).

#### Scenario: Three-level nesting
- **WHEN** a user is in `G1`, `G1` is in `G2`, and `G2` is in `G3`
- **THEN** resolution counts the user as a member of `G1`, `G2` and `G3`

#### Scenario: Group cycle
- **WHEN** `G1` is a member of `G2` and an admin adds `G2` as a member of `G1`
- **THEN** the operation fails with `CycleDetected`

#### Scenario: Group bounds exceeded
- **WHEN** a user's group graph is more than 10 levels deep, or reaches more than 1000 groups
- **THEN** resolution fails with the corresponding error

#### Scenario: Nesting would be too deep
- **WHEN** an admin nests a group so that the longest way through both groups would be more than 10 levels deep
- **THEN** the write is rejected with `DepthExceeded`
