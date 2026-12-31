## ADDED Requirements

### Requirement: A scope that names an unknown permission is refused
In a request for a user, a scope in the form of a permission SHALL be `invalid_scope` when the user does not hold it, no role of the realm grants it, no user of the realm holds it directly, and the realm did not register it. The device-authorization endpoint SHALL refuse such a scope before it gives out a code. A permission that the realm knows and the user does not hold is left out of the token of a first-party application without an error, when another scope of the request can be granted. When none can be granted, the request SHALL be `invalid_scope`. For a third-party application, a permission that the user does not hold SHALL make the request `invalid_scope`. A permission in Hearth's own reserved namespace counts as known. A refresh SHALL leave out a permission that the realm no longer knows.

#### Scenario: A misspelled permission
- **WHEN** an application asks for `docs.veiw` and the realm knows only `docs.view`
- **THEN** the answer is `invalid_scope`

#### Scenario: A misspelled permission in a device request
- **WHEN** a device asks for `docs.veiw` at the device-authorization endpoint and the realm does not know it
- **THEN** the answer is `400 invalid_scope` and no code exists

#### Scenario: A permission that somebody else holds directly
- **WHEN** a first-party application asks for `openid beta.access`, and no role grants `beta.access` and one other user holds it directly
- **THEN** the token is issued without it

#### Scenario: A permission that the user lacks
- **WHEN** a first-party application asks for `openid docs.view`, a role of the realm grants `docs.view`, and the user lacks it
- **THEN** the token is issued without it
