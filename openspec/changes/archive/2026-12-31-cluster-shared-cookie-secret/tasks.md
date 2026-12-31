## 1. Tests first (red)

- [x] 1.1 `tests/browser_session_on_every_node.rs`: a browser that signed in stays signed in when another process serves the same data.
- [x] 1.2 `two_nodes_that_start_on_an_empty_store_share_the_cookie_secret` in `tests/first_use_secret_races.rs`.
- [x] 1.3 A change of the storage key seals the secret again.

## 2. Implementation

- [x] 2.1 `web_cookie_secret` in the identity engine, made during the start.
- [x] 2.2 The router takes the secret from the engine.

## 3. Close-out

- [x] 3.1 The clustering guide and the configuration reference.
