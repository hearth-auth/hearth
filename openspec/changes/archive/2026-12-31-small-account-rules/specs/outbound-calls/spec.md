## ADDED Requirements

### Requirement: The secret of a webhook is never shown
No answer of the admin API SHALL hold the signing secret of a webhook, the answers to creating and changing the webhook included. A backup archive (`POST /admin/backup`) is the one exception: it holds the secret, so that a restored webhook still signs. A caller that lost the secret SHALL be able to set a new one.

#### Scenario: A webhook is created and read
- **WHEN** an administrator creates a webhook with a secret, reads it, lists all webhooks and changes one
- **THEN** none of the answers holds the secret
- **AND** deliveries are signed with it
