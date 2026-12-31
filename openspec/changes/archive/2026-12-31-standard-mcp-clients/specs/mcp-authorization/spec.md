## MODIFIED Requirements

### Requirement: Protected Resource Metadata
Hearth MUST support the RFC 9728 discovery flow. Hearth MUST publish its own Protected Resource Metadata (PRM) document at `/.well-known/oauth-protected-resource`. The PRM document MUST include `resource` (the server URI), `authorization_servers` (an array that holds the issuer of `server.default_realm`, or of the only realm when there is one; with several realms and no default, Hearth's own issuer), `scopes_supported` and `bearer_methods_supported`. An MCP server registered with Hearth MUST publish its own metadata at `/.well-known/oauth-protected-resource` on its own origin.

#### Scenario: Fetch Hearth's PRM
- **WHEN** a client requests `GET /.well-known/oauth-protected-resource`
- **THEN** the document's `authorization_servers` contains that issuer
- **AND** it carries `resource`, `scopes_supported` and `bearer_methods_supported`

## ADDED Requirements

### Requirement: Each realm has well-known documents for standard clients
Hearth SHALL serve the discovery document of a realm at `/.well-known/oauth-authorization-server/realms/{realm}` (RFC 8414 §3.1) and `/.well-known/openid-configuration/realms/{realm}`, and a resource document at `/.well-known/oauth-protected-resource/realms/{realm}` whose `authorization_servers` holds the realm issuer. The document at `/.well-known/oauth-protected-resource` SHALL name the issuer of `server.default_realm`, or of the only realm when there is one.

#### Scenario: A client starts from the resource document
- **WHEN** a client reads `/.well-known/oauth-protected-resource/realms/acme` and then the RFC 8414 address of the issuer it names
- **THEN** that document's `issuer` is the realm issuer, and its endpoints need no `X-Realm-ID`

#### Scenario: One realm
- **WHEN** a server has one realm and a client reads `/.well-known/oauth-protected-resource`
- **THEN** `authorization_servers` holds the issuer of that realm

### Requirement: A realm can accept Client ID Metadata Documents
When a realm sets `client_id_metadata_documents`, Hearth SHALL accept an `https` address as `client_id` and read the client's name and redirect addresses from the JSON document there. The realm's discovery document SHALL then say `client_id_metadata_document_supported: true`. The client is public, third party and always asks for consent. The setting SHALL be off by default, and Hearth SHALL then make no such request.

#### Scenario: An unregistered client signs a user in
- **WHEN** a client whose document lists its redirect address starts a sign-in in a realm that accepts documents
- **THEN** the user signs in, sees the consent page, and the client redeems the code with its address as `client_id`

#### Scenario: The setting is off
- **WHEN** a client uses an `https` address as `client_id` in a realm without the setting
- **THEN** the response is `400`, and Hearth sends no request to that address

#### Scenario: The setting is turned off later
- **WHEN** a realm turns the setting off, and a known client from a document starts a sign-in with its address, its stored identifier or a pushed request
- **THEN** the request is refused

### Requirement: Reading a metadata document is limited
Hearth SHALL read a metadata document only for a signed-in user, at most 10 times in 10 minutes for each user, over `https` to public addresses, without redirects. It SHALL refuse a document over 10 KB, one whose `client_id` is not its own address, and one with a `token_endpoint_auth_method` other than `none`. It SHALL read the document again at the first sign-in after an hour, and refuse the sign-in when that fails. These rules SHALL apply however the request names the client, a pushed request included. Hearth SHALL NOT unpack a compressed answer. A server SHALL read at most 16 documents at the same time.

#### Scenario: Nobody is signed in
- **WHEN** a browser with no session opens an authorization request with an `https` `client_id`
- **THEN** the user is sent to sign in, and Hearth has sent no request to that address

#### Scenario: The document names another client
- **WHEN** the document's `client_id` differs from its address
- **THEN** the authorization request is refused

### Requirement: The consent page shows where a metadata client comes from
For a client from a metadata document, the consent page SHALL show the host of the document and the host of the redirect address, and SHALL NOT show a logo from the document. It SHALL be shown at every sign-in: an earlier consent does not replace it.

#### Scenario: An unknown application asks for access
- **WHEN** a user reaches the consent page for such a client
- **THEN** the page shows both hosts

#### Scenario: The same application again
- **WHEN** a user who approved such a client starts another sign-in to it
- **THEN** the consent page is shown again, and a request with `prompt=none` gets `consent_required`
