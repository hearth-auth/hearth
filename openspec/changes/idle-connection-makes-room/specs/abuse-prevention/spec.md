## ADDED Requirements

### Requirement: One address holds a limited number of connections
The server SHALL limit the connections of one client address, an IPv4 address or an IPv6 `/64`, to `operational.max_connections_per_ip` (default 64, `0` for no limit). Peers in `server.trusted_proxies` SHALL be exempt.

At the limit, the server SHALL accept a new connection and close the connection of the same address that has been idle longest, also before the 75 seconds for a connection without a request are over. It SHALL NOT choose a connection that is in its TLS handshake, has a request in progress or has begun to send one, or a connection of another address. Over HTTP/2 it SHALL send `GOAWAY` first and SHALL close the connection at the latest after 5 seconds. At most a quarter of the limit, rounded up, SHALL be closing in this way at a time, and these connections SHALL still count against `operational.max_connections`.

When no connection can make room, the server SHALL close the new connection, count it in `hearth_connections_refused_per_ip_total`, and log a warning at most once a minute for each address.

#### Scenario: Most connections are idle
- **WHEN** an address holds 64 idle connections and opens one more
- **THEN** the new connection is served, and the one that has been idle longest is closed

#### Scenario: Every connection is busy
- **WHEN** an address holds 64 connections with a request in progress and opens one more
- **THEN** the new connection is closed and the 64 requests are answered

#### Scenario: A request arrives together with a new connection
- **WHEN** a request reaches the server on an idle connection before that connection is asked to close
- **THEN** the request is answered

#### Scenario: Many new connections from one address
- **WHEN** one address keeps opening connections
- **THEN** no connection of another address is closed for them
