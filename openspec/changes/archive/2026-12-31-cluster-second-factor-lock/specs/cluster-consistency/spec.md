## MODIFIED Requirements

### Requirement: Node-local state is per node
Attempt trackers (user login, IP login, magic link, password reset, registration), rate limiters and the KDF admission gate SHALL be per node. A client MUST NOT expect lockout counts or rate limits to agree between nodes, except for the count of wrong second-factor codes, which SHALL be one count for all nodes.

#### Scenario: Failed logins spread over two nodes
- **WHEN** a client fails a login three times on node A and three times on node B
- **THEN** each node counts three failures, not six

#### Scenario: A session cookie from another node
- **WHEN** a browser sends a session cookie issued by node A to node B
- **THEN** node B accepts the cookie, because the secret that signs it is not per node
