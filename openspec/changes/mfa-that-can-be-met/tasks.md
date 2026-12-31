## 1. Tests

- [x] 1.1 Every combination of allowed and held methods: a password or external sign-in is refused only where no allowed method can meet the requirement
- [x] 1.2 The file is refused for `webauthn_required`, for roles and for applications, and accepted where the list has a method that satisfies MFA
- [x] 1.3 The admin API and the console answer `400`, and a value from before can stay
- [x] 1.4 The list for the startup warning names the organizations and applications concerned

## 2. Implementation

- [x] 2.1 One function answers whether a list of methods can meet a requirement; sign-in, the file, the admin API and the console use it
- [x] 2.2 The startup warning

- [ ] Compare the requirements with the code again before the archive: the check of 2026-12-31 left a point open
