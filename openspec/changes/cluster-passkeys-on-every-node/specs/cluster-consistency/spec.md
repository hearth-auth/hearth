## ADDED Requirements

### Requirement: A passkey ceremony can end on another node
A node SHALL accept the answer to a passkey challenge that another node handed out. A challenge SHALL be bound to its realm, to its user when it was made for one, and to its purpose (add a passkey, or sign in). It SHALL expire after five minutes.

#### Scenario: Another node gets the answer
- **WHEN** node A hands out a sign-in challenge and the browser sends the correct answer to node B
- **THEN** node B signs the user in

#### Scenario: A challenge from another realm
- **WHEN** an answer to a challenge of one realm is sent to another realm
- **THEN** the node refuses it

### Requirement: A passkey challenge is used once in the whole cluster
An answer of a registered passkey SHALL use the challenge up on all nodes, also when the answer is refused.

#### Scenario: One answer reaches two nodes at once
- **WHEN** the same correct answer reaches node A and node B at the same moment
- **THEN** exactly one of them signs the user in

### Requirement: A stranger's passkey requests store no challenge data
Handing out a challenge SHALL NOT write to the store. An answer of a passkey that is not registered SHALL NOT store that the challenge was used.

#### Scenario: Many challenges
- **WHEN** a client asks for many sign-in challenges and answers none
- **THEN** the store does not grow
