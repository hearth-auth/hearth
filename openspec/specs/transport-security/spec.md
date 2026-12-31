# transport-security Specification

## Purpose
The key exchange of every TLS connection that Hearth accepts or opens: the HTTPS listener, the links between cluster nodes, and calls to other servers.
## Requirements
### Requirement: TLS 1.3 connections prefer a post-quantum key exchange
Every TLS 1.3 connection that Hearth accepts or opens SHALL offer the hybrid key exchange X25519MLKEM768 and SHALL prefer it. This covers the HTTPS listener, the links between cluster nodes, and calls to identity providers, webhooks, mail servers and telemetry collectors. Hearth SHALL also offer X25519 and P-256, so that a peer without post-quantum support connects.

#### Scenario: A client with post-quantum support
- **WHEN** a client that offers only X25519MLKEM768 connects to the HTTPS listener
- **THEN** the connection is made with X25519MLKEM768

#### Scenario: A client without post-quantum support
- **WHEN** a client that offers only X25519 or only P-256 connects to the HTTPS listener
- **THEN** the connection is made with the key exchange that the client offers

#### Scenario: Cluster nodes
- **WHEN** a node opens a connection to another node
- **THEN** the connection is made with X25519MLKEM768

