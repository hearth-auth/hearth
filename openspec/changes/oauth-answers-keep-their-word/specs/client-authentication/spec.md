## ADDED Requirements

### Requirement: Dynamic registration keeps the logout addresses
Dynamic registration SHALL accept `post_logout_redirect_uris`, `backchannel_logout_uri` and `frontchannel_logout_uri`, store them, and return them in the answer. An address that the admin API would refuse SHALL be `400 invalid_client_metadata`. A front-channel or back-channel logout address SHALL name a host and SHALL NOT contain a user name or a backslash.

#### Scenario: A client registers its logout addresses
- **WHEN** a client registers with the three fields
- **THEN** the answer repeats them
- **AND** a sign-out may return to one of the `post_logout_redirect_uris`
