## 1. Chains stay resolvable

- [x] 1.1 Test first: no write through the API or `hearth.yaml` makes a chain its holders cannot resolve.
- [x] 1.2 Test first: an old chain that is too deep can change, but not grow.
- [x] 1.3 Raise session versions after the write lock is released.

## 2. Complete lists

- [x] 2.1 Test first: lists read page by page hold every entry once.
- [x] 2.2 The console and the user import read every role.

## 3. Group members

- [x] 3.1 Test first: a sub-admin cannot add somebody who outranks them to a group.
