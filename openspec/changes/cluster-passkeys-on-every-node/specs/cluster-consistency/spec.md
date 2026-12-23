## ADDED Requirements

### Requirement: A passkey ceremony can end on another node
A node SHALL accept the answer to a passkey challenge that another node handed out. A challenge SHALL be bound to its realm, its user when it was made for one, and its purpose (add a passkey, or sign in), and SHALL expire after five minutes. A challenge SHALL be used at most once in the whole cluster. An answer of a registered passkey SHALL use it up, also when the answer is refused. Handing out a challenge SHALL NOT write to the store, and an answer of an unknown passkey SHALL NOT store that the challenge was used.

#### Scenario: Another node gets the answer
- **WHEN** node A hands out a sign-in challenge and the browser sends the correct answer to node B
- **THEN** node B signs the user in

#### Scenario: One answer reaches two nodes at once
- **WHEN** the same correct answer reaches node A and node B at the same moment
- **THEN** exactly one of them signs the user in

#### Scenario: A challenge from another realm
- **WHEN** an answer to a challenge of one realm is sent to another realm
- **THEN** the node refuses it
