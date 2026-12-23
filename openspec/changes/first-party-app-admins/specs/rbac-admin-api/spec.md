## ADDED Requirements

### Requirement: First-party apps need a full admin
Only a caller with `hearth.admin` SHALL create an OAuth client with `trust_level` `first_party`, change a client's `trust_level` to `first_party`, or change, delete or regenerate the secret of a client that is `first_party`. Any other caller SHALL get `403`, and nothing SHALL change. `hearth.clients.admin` SHALL be enough for the same operations on `third_party` clients, and to list and read every client.

#### Scenario: Registering a first-party app as a clients admin
- **WHEN** a caller with `hearth.clients.admin` only posts a client with `trust_level` `first_party` to `POST /admin/applications` or `POST /clients`
- **THEN** the response is `403` and no client is created

#### Scenario: Making an app first-party as a clients admin
- **WHEN** that caller sends `PATCH /admin/applications/{id}` with `trust_level` `first_party` for a third-party client
- **THEN** the response is `403` and the client stays third-party

#### Scenario: Changing a first-party app as a clients admin
- **WHEN** that caller changes the redirect URIs of a first-party client, regenerates its secret or deletes it
- **THEN** the response is `403`, no secret is returned, and the client is unchanged

#### Scenario: Third-party apps
- **WHEN** that caller creates, changes or deletes a third-party client, or regenerates its secret
- **THEN** the operation succeeds
