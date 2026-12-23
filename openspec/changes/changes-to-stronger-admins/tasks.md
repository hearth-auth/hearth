## 1. One rule for giving and taking

- [x] 1.1 Test first: one table over every REST way to give somebody something.
- [x] 1.2 A test over the source fails for a new write that does not name who receives it.
- [x] 1.3 Test first: a user admin does not read the sessions or OAuth consents of somebody who outranks them.
- [x] 1.4 Test first: SCIM adds nobody who outranks the caller, and a group with a stronger member keeps its slug.
- [x] 1.5 Test first: an archived role or permission gives the caller nothing when it returns to the file.

## 2. Role edits and token limits

- [x] 2.1 Test first: an edit that takes a stronger holder over a limit is refused, one that does not is accepted.
- [x] 2.2 Test first: a reload logs the number of holders it takes over a limit.

## 3. Role chains in `hearth.yaml`

- [x] 3.1 Test first: one limit in every order of the file.

## 4. Later

- [ ] 4.1 Make the check and the write one step, so that somebody who becomes a full admin in between is covered.
