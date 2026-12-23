## 1. Implementation

- [x] 1.1 Ask every voter, and count a node as removed when a majority of the other voters say so
- [x] 1.2 End the process when the Raft core stopped
- [x] 1.3 Refuse to start when the store holds a cluster's state and the Raft log is missing
- [x] 1.4 Compare the store with every peer before a node with data initialises a cluster
- [x] 1.5 Ask the peers before an empty node initialises a cluster too, and refuse to start beside a running one
- [x] 1.6 Refuse every Raft RPC of a cluster that was not formed from the data this node holds
- [x] 1.7 Keep a node without a cluster ID out of Raft until every peer has answered, and end a voter that lost its data
- [x] 1.8 Create `raft.db` so that a kill during its creation does not stop the next start
