## 1. Where a role may be assigned

- [x] 1.1 Test first: a role of kind `realm` is refused for an organization, a role of kind `organization` for the realm, for users and for groups.
- [x] 1.2 Check the kind in the one place that every assignment passes.
- [x] 1.3 The console offers only the roles that fit.
- [x] 1.4 `scope_kind` in the REST bodies of a role.

## 2. Built-in roles

- [x] 2.1 Test first: a built-in role keeps its own permissions, parents, name and scope, and is not deleted; more can be added.
- [x] 2.2 Refuse the change with `409 built_in_role`.

## 3. The admin API

- [x] 3.1 Test first: an unknown user gets no role and joins no group.
- [x] 3.2 Test first: members and invitations of an organization over HTTP.
- [x] 3.3 Test first: errors of `/admin` are JSON.
