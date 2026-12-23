## MODIFIED Requirements

### Requirement: A-2 Global request shaper
The server SHALL apply a per-client and a per-realm request-rate limit to all public routes except the probes `/healthz` and `/readyz`, counted in a sliding one-second window. The shaper SHALL be on when `security.request_shaper` is absent. The defaults SHALL be 100 requests per second per IP and 1000 requests per second per realm. Both limits SHALL be configurable under `security.request_shaper` (`ip_rps`, `realm_rps`), where `0` disables that dimension. A shed request SHALL receive `429 Too Many Requests` with `Retry-After: 1` and a JSON body whose `limiter` field is `shaper`.

#### Scenario: One address floods the server
- **WHEN** one client address sends more than `ip_rps` requests in one second
- **THEN** the excess requests receive `429` with `Retry-After: 1`

#### Scenario: One realm is flooded from many addresses
- **WHEN** requests naming one realm exceed `realm_rps` in one second
- **THEN** the excess requests receive `429`, and requests to other realms are unaffected

#### Scenario: A probe shares its address with busy clients
- **WHEN** other requests from the address of a health probe are over `ip_rps`
- **THEN** `/healthz` and `/readyz` still answer the probe

## ADDED Requirements

### Requirement: A client cannot hold a connection without progress
The server SHALL answer `504` when the JSON body of a request does not arrive within `operational.request_timeout_secs`, on every route and before it checks credentials. The server SHALL close a connection when its client takes no response bytes for `operational.request_timeout_secs`, or for ten times as long after a successful response of more than 1 MiB on that connection. A client that takes some bytes within that time SHALL keep its connection. The server SHALL log a warning with the route and the number of bytes sent when it closes a connection for this reason.

#### Scenario: A body that never ends
- **WHEN** a client without credentials sends part of a JSON body to `/admin/backup` and then nothing
- **THEN** the server answers `504` after `operational.request_timeout_secs`

#### Scenario: A client that stops reading
- **WHEN** a client sends requests and reads no response
- **THEN** the server closes the connection after `operational.request_timeout_secs`

#### Scenario: A slow download of a large file
- **WHEN** a client reads the first megabytes of a backup fast and then 50 KB/s
- **THEN** it gets the whole file

#### Scenario: A large download that stops
- **WHEN** a client stops reading a response of more than 1 MiB
- **THEN** the server closes the connection after ten times `operational.request_timeout_secs`, logs a warning, and the client sees an incomplete response
