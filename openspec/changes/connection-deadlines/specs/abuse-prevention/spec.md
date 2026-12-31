## MODIFIED Requirements

### Requirement: A-2 Global request shaper
The server SHALL apply a per-client and a per-realm request-rate limit to all public routes except the probes `/healthz` and `/readyz`, the static files under `/ui/static/` and the favicon, counted in a sliding one-second window. The shaper SHALL be on when `security.request_shaper` is absent. The defaults SHALL be 100 requests per second per IP and 1000 requests per second per realm. Both limits SHALL be configurable under `security.request_shaper` (`ip_rps`, `realm_rps`), where `0` disables that dimension. A shed request SHALL receive `429 Too Many Requests` with `Retry-After: 1` and a JSON body whose `limiter` field is `shaper`.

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

The server SHALL close a connection on which no request has been in progress for 75 seconds, counted from the accept or from the end of the last request. Over HTTP/2 it SHALL send `GOAWAY` first. A request is in progress from its complete head until its response is sent or dropped. `PING` and `SETTINGS` frames and an unfinished head SHALL NOT count as a request. A head that has begun over HTTP/1.1 SHALL be complete within `operational.header_read_timeout_secs`.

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

#### Scenario: An HTTP/2 connection without a request
- **WHEN** a client opens an HTTP/2 connection, answers every `PING` and sends no complete request
- **THEN** the server sends `GOAWAY` and closes the connection after 75 seconds

#### Scenario: An event stream
- **WHEN** the server writes to a response for longer than 75 seconds, with pauses of any length
- **THEN** the connection stays open until the response ends

#### Scenario: An HTTP/2 response that is never taken
- **WHEN** a client asks for a resource and gives the stream no window
- **THEN** the server closes the connection after `operational.request_timeout_secs`

#### Scenario: A pause between two requests
- **WHEN** a client sends its next request 70 seconds after the last response
- **THEN** the server answers it on the same connection
