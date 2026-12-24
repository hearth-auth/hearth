## 1. Tests first (red)

- [x] 1.1 `tests/session_lifetimes.rs`: refresh, use of a page, a lower limit, the absolute limit of an app, the limit of concurrent sessions.
- [x] 1.2 `tests/password_and_required_action_flows.rs`: an expired password, a first password, an old session cookie, the cookie of the flow, the time of a refused sign-in, the CAPTCHA pages, a user created while the request is cut.
- [x] 1.3 Engine tests: a peppered password, the comparison hash after a cost change, an app opened while its browser signs out.

## 2. Implementation

- [x] 2.1 The session record holds what opened the session, the time of the sign-in and the time of the last use. Older records count as sign-ins.
- [x] 2.2 The realm's session limits are kept in memory next to the realm's status and are checked with the limits in the session.
- [x] 2.3 The password's age is checked where the pending required actions are collected.
- [x] 2.4 `docs/guides/configuration-reference.md`, `docs/guides/required-actions.md` and the password policy examples.
