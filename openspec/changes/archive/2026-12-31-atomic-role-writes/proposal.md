## Why

Role, group and assignment writes read first and wrote later. Two requests at the same moment could create two roles with one name, restore a permission that was just removed, bring a deleted role back, or store one assignment twice, so that removing it once left the role granted.

## What Changes

- A change of a role or a group applies to the record as it is at the moment of the write.
- A role name and a group slug have one owner.
- One subject, role and scope is one assignment. Its ID follows from these three values.
- A role or a group that is being deleted takes no new assignment, member or organization grant.
- Two changes at the same moment cannot close a circle of groups or of roles.
- A rename moves the organization grants of the role in the same write.
- An extra organization role is stored only while the user is a member.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rbac-model`: one added requirement.
