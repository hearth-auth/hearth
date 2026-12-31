## ADDED Requirements

### Requirement: A metadata-document client is named by its address
For a client from a Client ID Metadata Document, the client identifier in authorization, pushed and token requests, and in every token Hearth issues, SHALL be the address of the document. Consent lists and the admin API name the client by its stored identifier. The document SHALL NOT make Hearth fetch a client key set.

#### Scenario: The ID token names the address
- **WHEN** such a client redeems a code
- **THEN** the ID token's `aud` and `azp` and the access token's `client_id` are the address of the document
