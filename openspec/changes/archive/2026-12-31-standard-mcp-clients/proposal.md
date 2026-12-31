## Why

A standard MCP or OAuth client starts from the address of a server and finds the rest itself. Hearth
served no RFC 8414 document and no resource document for a realm, required `state` from clients that use
PKCE, and gave a browser app no way to register. The MCP specification of 2026-07-28 also replaces
dynamic registration with Client ID Metadata Documents, which Hearth did not support.

## What Changes

- Each realm has discovery documents at the RFC 8414 and RFC 9728 addresses.
- `/.well-known/oauth-protected-resource` names the issuer of the default realm or of the only realm.
- `state` is optional when the request has PKCE or a `nonce`.
- An authorization request without `scope` from a client that must name one says so in the error.
- A browser app can call `/register`, and then reads token answers from the origin of its redirect address.
- A realm can accept Client ID Metadata Documents: the `client_id` is an `https` address, and Hearth reads
  the client's name and redirect addresses from it. This is off by default.

## Capabilities

### Modified Capabilities
- `mcp-authorization`: realm documents, Client ID Metadata Documents.
- `oidc-provider`: optional `state`, the missing-scope error, cross-origin registration.
- `client-authentication`: how a metadata-document client is named.

## Impact

New setting `realms.<name>.auth.dcr.client_id_metadata_documents`. When it is on, Hearth sends `GET` requests
to addresses that signed-in users' applications name, through the same guards as its other outgoing requests.
