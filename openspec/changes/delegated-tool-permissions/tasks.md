## 1. Server

- [x] 1.1 `token_exchange_clients` in `hearth.yaml`, the admin API, the console and the backup.
- [x] 1.2 Refuse the exchange of a token that belongs to an application that does not list the client.
- [x] 1.3 Give a delegated token the user's tool permissions for its scopes, and keep each deny.
- [x] 1.4 Resolve the scopes again for a new target.
- [x] 1.5 Refuse an exchange that repeats a revoked delegation.
- [x] 1.6 Treat an actor token without a scope as an empty scope.
