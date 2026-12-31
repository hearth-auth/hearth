## 1. Engine
- [x] 1.1 `ask_user` on a user attribute definition, refused without `required` and on organizations
- [x] 1.2 Every way to create a user adds `COMPLETE_PROFILE` when an asked value is missing
- [x] 1.3 `complete_profile` stores the answers and removes the action in one write

## 2. Page
- [x] 2.1 `GET` and `POST /required-action/COMPLETE_PROFILE`
- [x] 2.2 Tests in a browser: sign-up, invitation, second factor, forged and altered forms

## 3. Documentation
- [x] 3.1 Required actions guide, configuration reference, admin API guide, `hearth.example.yaml`
