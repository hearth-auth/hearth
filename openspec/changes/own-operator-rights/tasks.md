## 1. An operator keeps their own rights

- [x] 1.1 Test first: the account, over the console and the admin API.
- [x] 1.2 Test first: every admin and SCIM route, sent by an operator with their own user id, leaves the account active.
- [x] 1.3 Test first: every console route that takes a role, a permission or a membership away, for each way to hold the rights.
- [x] 1.4 Test first: an operator over each token limit still runs the console and can undo the change there.

## 2. The console says who is an administrator

- [x] 2.1 Test first: the table lists every holder, and "Revoke" names what else gives the rights.

## 3. Later

- [ ] 3.1 Two operators who remove each other at the same moment, and one operator who sends two removals of their own rights at the same moment, are not covered: the check and the write are two steps.
