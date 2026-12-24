## 1. Login

- [x] 1.1 Create the login with the agent, and refuse changes to it through the app routes
- [x] 1.2 Tokens carry only listed scopes; an empty list gives none
- [x] 1.3 Suspend, revoke, reactivate and delete act on the login
- [x] 1.4 Count every request that serves an agent, and suspend above the threshold
- [x] 1.5 `GET`/`PATCH /v1/agents/{id}/login`, `POST /v1/agents/{id}/login/secret`
- [x] 1.6 Refuse agent logins while the capability is off
- [x] 1.7 Backup and restore keep the login

## 2. Removal

- [x] 2.1 Remove the API keys: engine, routes, types, bench, docs
