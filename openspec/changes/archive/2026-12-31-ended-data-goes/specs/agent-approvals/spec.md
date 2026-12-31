## ADDED Requirements

### Requirement: An ended request is kept for 90 days
An approval request SHALL be kept for 90 days after it was approved or denied, or, when nobody answered, after its `expires_at`. After that time the cleanup SHALL delete it. The record that a capability token was used SHALL NOT be deleted before the approval request itself. A capability token whose approval request does not exist SHALL be refused.

#### Scenario: A decided request
- **WHEN** 90 days have passed since a request was denied
- **THEN** the cleanup deletes it, and the list of requests no longer shows it

#### Scenario: A used capability token after the cleanup
- **WHEN** a capability token that was used is presented again after the cleanup ran
- **THEN** it is refused
