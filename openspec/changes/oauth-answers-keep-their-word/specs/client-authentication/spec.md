## ADDED Requirements

### Requirement: Dynamic registration keeps the logout addresses
Dynamic registration SHALL accept `post_logout_redirect_uris`, `backchannel_logout_uri` and `frontchannel_logout_uri`, store them, and return them in the answer. An address that the admin API would refuse SHALL be `400 invalid_client_metadata`. A front-channel or back-channel logout address SHALL name a host and SHALL NOT contain a user name or a backslash.

#### Scenario: A client registers its logout addresses
- **WHEN** a client registers with the three fields
- **THEN** the answer repeats them
- **AND** a sign-out may return to one of the `post_logout_redirect_uris`

### Requirement: A third-party application always asks for consent
Hearth SHALL refuse a change that sets `require_consent: false` on an application that is third party after the change.

#### Scenario: An operator turns the consent off
- **WHEN** an operator updates a third-party application with `require_consent: false`
- **THEN** the change is refused with `400`, and the application still asks
