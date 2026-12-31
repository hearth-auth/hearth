## ADDED Requirements

### Requirement: Only an ID token is a logout hint
The `id_token_hint` of a logout request SHALL be an ID token. Hearth SHALL refuse any other kind of token there, and SHALL then end no session.

#### Scenario: An access token as the hint
- **WHEN** a client calls `/end_session` with a valid access token as `id_token_hint`
- **THEN** the request is refused
- **AND** the session of that token stays
