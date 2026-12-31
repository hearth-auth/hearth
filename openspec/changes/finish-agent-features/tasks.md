## 1. Approvals

- [x] 1.1 Accept a token for a registered resource, and the token of a third-party application for a user
- [x] 1.2 Check the consent, the application and the user again at the call
- [x] 1.3 Mail to the user, at most one in five minutes, and the number on the account page
- [x] 1.4 Read the requests of a user from an index

## 2. AATs and transaction tokens

- [x] 2.1 Issue, derive, validate and revoke AATs with the login of the agent
- [x] 2.2 Issue and consume transaction tokens with the login of the agent
- [x] 2.3 End them with the token they were made from

## 3. Trust policies

- [x] 3.1 A realm administrator creates and deletes them; an operator needs a token made on the server
- [x] 3.2 The console obeys them
- [x] 3.3 Backups contain them, and a restore lifts no limit

## 4. Agents

- [x] 4.1 `agent_auth.requests_per_minute`
- [x] 4.2 `dpop_bound_access_tokens`
- [x] 4.3 Console pages, and `404` for a capability that is off
- [x] 4.4 One row for each actor on the delegations page, and a revoke that lasts
- [x] 4.5 Audit events for refused tool calls, and the client of a token exchange

## 5. Guides

- [x] 5.1 Reference, configuration, upgrade and retention guides
