## 1. Tests

- [x] 1.1 A flow that asks for one step starts and finishes no other step
- [x] 1.2 Wrong e-mail codes at set-up lock the second factor
- [x] 1.3 Each removal and a required password change send the mail
- [x] 1.4 A withdrawn authenticator app can be removed with its code, and not with a wrong one
- [x] 1.5 The magic-link endpoint by name, by ID, by a name that looks like an ID, and for realms that cannot be reached by name
- [x] 1.6 A recovery code removes the app or replaces the codes once, and confirms nothing else
- [x] 1.7 A replacement left half way changes nothing, a confirmed one ends the old app, codes and sessions, and one code works once for two requests at the same moment

## 2. Implementation

- [x] 2.1 One check for all required-action pages
- [x] 2.2 The mails, the withdrawn authenticator app, and the realm lookup
- [x] 2.3 At most 100,000 passkey challenges wait at a time; a new one replaces the oldest of the realm that holds the most
- [x] 2.4 A recovery code on the account page for the app and the codes
- [x] 2.5 The new app waits beside the old one until it is confirmed

- [ ] Compare the requirements with the code again before the archive: the check of 2026-12-31 left a point open
