## 1. Admin permissions work in the whole realm

- [x] 1.1 Test first: a user with an admin role in one organization gets `403` from the admin API and SCIM; a role held in the whole realm still counts in an organization's token.
- [x] 1.2 Count only realm-wide permissions wherever a token opens an admin route.
- [x] 1.3 Test first: assigning an admin role for one organization answers `400` and stores nothing; an organization role is still accepted.
- [x] 1.4 Refuse such an assignment in the REST API and the console.
