## Why

A recording of a connection made today can be decrypted later, when quantum computers can break the classical key exchange. The hybrid key exchange X25519MLKEM768 protects against that and is as strong as the classical one if the new part fails. `rustls` deprecates its `ring` provider, `ring` has no post-quantum algorithms, and Hearth already ships `aws-lc-rs` for RSA key generation.

## What Changes

- `aws-lc-rs` replaces `ring` for signatures, encryption, hashes and TLS. `ring` leaves the server.
- TLS 1.3 connections offer X25519MLKEM768 first: the HTTPS listener, the links between cluster nodes, and calls to other services.
- Formats of keys, tokens, stored data and backups stay the same.

## Capabilities

### New Capabilities
- `transport-security`: which key exchanges a TLS connection uses.

### Modified Capabilities
- `oidc-provider`: the RSA ID-token key no longer names `ring`.

## Impact

- **Clients without post-quantum support:** they connect as before, with a classical key exchange.
- **Tokens:** no change. Post-quantum signatures are a separate decision.
- **Network devices:** the first message of a TLS connection grows by about 1.2 KB.
