## ADDED Requirements

### Requirement: A metadata-document client is named by its address
For a client from a Client ID Metadata Document, the issued `client_id` SHALL be the address of the document, in every request and in every field Hearth issues that names the client. The document SHALL NOT make Hearth fetch a client key set.

#### Scenario: The ID token names the address
- **WHEN** such a client redeems a code
- **THEN** the ID token's `aud` and `azp` and the access token's `client_id` are the address of the document
