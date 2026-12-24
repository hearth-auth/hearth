## 1. Make room

- [x] 1.1 Test first: a new connection at the limit is served, and the longest-idle one of its address is closed.
- [x] 1.2 Test first: a busy or starting connection is never chosen, and connections that do not go cannot pile up.
- [x] 1.3 Test first: a request that arrives together with the new connection is answered.
- [x] 1.4 The connections of other addresses stay, and `max_connections` still holds.
