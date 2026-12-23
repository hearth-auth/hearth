## 1. Implementation

- [x] 1.1 Store roles and groups with a conditional write
- [x] 1.2 Store and remove an assignment with its index rows in one write
- [x] 1.3 Refuse a grant of a role that is being deleted
- [x] 1.4 Tests that force the order of the two requests
- [x] 1.5 Move and remove organization grants in the write that renames or creates the role
- [x] 1.6 Refuse a circle of groups or roles that two requests would close together
- [x] 1.7 Delete a group with its memberships and assignments
- [x] 1.8 Store an extra organization role only while the membership is unchanged
