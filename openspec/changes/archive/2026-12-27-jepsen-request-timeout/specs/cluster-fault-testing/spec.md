## MODIFIED Requirements

### Requirement: Client answers map to Jepsen outcomes
The harness client SHALL record each operation's outcome by this mapping:

| Hearth answer | Write | Read |
|---|---|---|
| `2xx` | `:ok` | `:ok` |
| `503` with `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN` | `:info` | not applicable |
| `503` with `HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN` | `:info` | not applicable |
| `503` with `HEARTH_CLUSTER_UNAVAILABLE` | `:fail` | `:fail` |
| `504` (the request timed out in the server) | `:info` | `:fail` |
| Timeout or connection error | `:info` | `:fail` |
| Any other error | `:fail` | `:fail` |

A membership call SHALL count as a write. The history SHALL keep the HTTP status and the Hearth error code of every failed or unknown operation.

#### Scenario: A write times out
- **WHEN** a write gets no answer before the client timeout
- **THEN** the history records it as `:info`
- **AND** the checker treats it as possibly applied

#### Scenario: A write times out in the server
- **WHEN** a write is answered with `504`
- **THEN** the history records it as `:info`, because the server can still make the write (W3)

#### Scenario: An unavailable write is seen later
- **WHEN** a write recorded as `:fail` with `HEARTH_CLUSTER_UNAVAILABLE` is visible in a final read
- **THEN** the checker reports a W3 violation
