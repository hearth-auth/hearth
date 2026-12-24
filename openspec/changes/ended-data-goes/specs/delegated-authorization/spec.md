## ADDED Requirements

### Requirement: A revoked delegation stays revoked
A revoked delegation SHALL be kept until the subject token it was made from has expired. Until then, the server SHALL refuse a token exchange by the same actor with that subject token.

#### Scenario: Exchange after the delegated token expired
- **WHEN** a user revoked a delegation, the delegated token has expired, and the actor exchanges the same subject token again
- **THEN** the server refuses with `invalid_grant`
