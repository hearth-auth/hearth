## Why

A member of a cluster can lose its log, its Raft core or its place in the cluster. Some of these states were silent: the node stayed up and answered with a misleading reason, or one wrong answer of a peer took a healthy node out for good.

## What Changes

- A node takes the answer of its peers that it was removed as true only when a majority of the other voters it knows give that answer.
- A node whose Raft core stopped ends its process with the reason.
- A node whose store holds the state of a cluster does not start without its Raft log.
- **BREAKING:** a cluster forms only when every peer has answered and holds the same data, or none. An empty node with the lowest ID does not start when a peer already belongs to a cluster.
- **BREAKING:** a node that holds data does not join a cluster that was not formed from the same data.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cluster-membership`: three added requirements, one changed requirement.
