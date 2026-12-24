## MODIFIED Requirements

### Requirement: Transaction tokens
A transaction token MUST be single-use, bound to one transaction ID. Hearth SHOULD support short-lived, non-replayable transaction tokens for single agent-to-agent transactions, per draft-oauth-transaction-tokens-for-agents. A transaction token MUST expire within 60 seconds. It MUST include `txn` (the transaction ID), `sub` (the requesting agent), `aud` (the target agent) and `act` (the delegation context, when acting for a user). Hearth MUST track the `txn` claim to prevent replay: until 24 hours after the `exp` of the token, Hearth MUST refuse another token for the same `txn` in the same realm. After that time the `txn` MAY get a new token, whether or not the cleanup has run, and the cleanup SHALL delete the record of it. Deleting the record MUST NOT make a token usable again.

#### Scenario: A token is consumed twice
- **WHEN** a transaction token is consumed, and then consumed again
- **THEN** the second consumption is refused

#### Scenario: A transaction ID is reused
- **WHEN** a second transaction token is requested for a `txn` whose last token expired less than 24 hours ago or is still valid
- **THEN** the request is refused

#### Scenario: A transaction ID after 24 hours
- **WHEN** 24 hours have passed since the `exp` of the last token for a `txn`, and several tokens are requested for it at the same time
- **THEN** exactly one request gets a token
- **AND** the earlier token stays refused

#### Scenario: The lifetime
- **WHEN** a transaction token is issued
- **THEN** its `exp` is at most 60 seconds after its `iat`
