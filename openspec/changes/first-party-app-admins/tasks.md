## 1. First-party apps need a full admin

- [x] 1.1 Test first: with `hearth.clients.admin` only, each write to a first-party app answers `403` and changes nothing; each write to a third-party app works; `hearth.admin` can do both.
- [x] 1.2 Check the trust level of the requested and of the stored app on every write route.
- [x] 1.3 State the rule in the admin API guide and the API reference.
