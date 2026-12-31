## ADDED Requirements

### Requirement: All nodes share the browser and nonce secrets
The secret that signs browser cookies and the DPoP nonce secret of a realm SHALL be stored and replicated. A node SHALL make one only if none is stored, and that check and the write SHALL be one step. A secret SHALL be sealed with the storage key when one is set. It SHALL stay the same after a restart.

#### Scenario: A restart
- **WHEN** a node restarts while a browser holds a session cookie
- **THEN** the browser is still signed in

#### Scenario: Two nodes start at the same moment on an empty store
- **WHEN** both find no cookie secret
- **THEN** both use the one that was stored first

## MODIFIED Requirements

### Requirement: Node-local state is per node
Attempt trackers (user login, IP login, magic link, password reset, registration), rate limiters and the KDF admission gate SHALL be per node. A client MUST NOT expect lockout counts or rate limits to agree between nodes, except for the count of wrong second-factor codes, which SHALL be one count for all nodes.

#### Scenario: Failed logins spread over two nodes
- **WHEN** a client fails a login three times on node A and three times on node B
- **THEN** each node counts three failures, not six

#### Scenario: A session cookie from another node
- **WHEN** a browser sends a session cookie issued by node A to node B
- **THEN** node B accepts the cookie, because the secret that signs it is not per node
