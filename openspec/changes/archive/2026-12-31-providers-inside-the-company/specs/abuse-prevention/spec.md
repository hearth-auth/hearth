## MODIFIED Requirements

### Requirement: A-31 Federation JWT leeway
The clock-skew leeway applied to an upstream OIDC ID token's `exp` and `nbf` SHALL be configurable per identity provider as `realms.<name>.federation.providers.<name>.leeway_seconds`, SHALL default to 60 seconds, and SHALL be capped at 300 seconds: a larger configured value SHALL be clamped to 300.

#### Scenario: Default leeway
- **WHEN** an upstream ID token expired 61 seconds ago and the connector sets no leeway
- **THEN** the token is rejected

#### Scenario: Wider leeway for a drifting IdP
- **WHEN** a connector sets `leeway_seconds: 120` and the token expired 120 seconds ago
- **THEN** the token is accepted

#### Scenario: Leeway above the ceiling
- **WHEN** a connector sets `leeway_seconds: 600` and the token expired 301 seconds ago
- **THEN** the token is rejected, because the effective leeway is 300 seconds
