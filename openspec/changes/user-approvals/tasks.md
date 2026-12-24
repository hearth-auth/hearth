## 1. Request

- [x] 1.1 Failing test: user delegates, agent asks, user approves, the call works once, the second is refused
- [x] 1.2 Agent, user and chain come from the delegated token
- [x] 1.3 `parameters`: compared by value, duplicate keys and large numbers refused, size and depth limits

## 2. Decision

- [x] 2.1 The user in the request or an agent administrator decides; no token with `act`, no client token
- [x] 2.2 Audit: who asked, who decided
- [x] 2.3 Account page, with every parameter visible

## 3. Call

- [x] 3.1 Only the asking agent reads the capability token
- [x] 3.2 Live checks at the call; one call for each approval

## 4. Removal

- [x] 4.1 Remove the approval webhook, its outbox task and its keys
