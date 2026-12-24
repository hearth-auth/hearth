## ADDED Requirements

### Requirement: Registered post-logout redirect URIs are validated when stored
When an OAuth client's `post_logout_redirect_uris` are set — through the admin API, the `hearth.yaml` application config, or config reconcile — each entry SHALL satisfy the same rules as a registered redirect URI: it SHALL be an absolute URI; its scheme SHALL be `https`, or `http` only for a loopback host (`localhost`, `127.0.0.1`, `[::1]`), or a custom native-app scheme; it SHALL NOT contain a fragment; and it SHALL NOT contain a wildcard. An entry that breaks these rules SHALL be refused: the admin API SHALL answer `400`, and a `hearth.yaml` holding such a value SHALL fail the configuration check so the server does not start. The check SHALL run whenever the field is set; a value already stored, or restored from a backup or record import, SHALL NOT be re-validated until the field is set again.

#### Scenario: The admin API refuses a disallowed value
- **WHEN** a client is updated with a `post_logout_redirect_uris` entry that is a `javascript:` URI, a wildcard, a value with a fragment, or a non-loopback `http` URI
- **THEN** the request is refused with `400` and the client's stored list is unchanged

#### Scenario: A redirect-shaped value is accepted
- **WHEN** a client is updated with `post_logout_redirect_uris` holding an `https` URI, a loopback `http` URI, or a native-app custom-scheme URI
- **THEN** the values are stored

#### Scenario: A hearth.yaml with a bad value does not start
- **WHEN** a `hearth.yaml` application declares a `post_logout_redirect_uris` entry that breaks the rules
- **THEN** the configuration check reports the field and the server does not start

#### Scenario: A stored value is not re-validated
- **WHEN** a client holds a `post_logout_redirect_uris` value stored before this check and is updated without sending the `post_logout_redirect_uris` field
- **THEN** the update succeeds and the stored value is unchanged
