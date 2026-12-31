## 1. Admin calls read the rights live

- [x] 1.1 Test first: one test through the REST API for each way to lose an admin right, with the token issued before.
- [x] 1.2 Test first: SCIM, client registration, the decisions of an agent administrator, and an operator token in the system realm.
- [x] 1.3 Test: a token does not gain a right the caller got later, and losing one right keeps the others.
- [x] 1.4 Test first: every node of a three-node cluster refuses the old token.
- [x] 1.5 Test first: rights that cannot be read give `503`.

## 2. Guides

- [x] 2.1 The guides say when a role change takes effect for admin access and for other APIs.
