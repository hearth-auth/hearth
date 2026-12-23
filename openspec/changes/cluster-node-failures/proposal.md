## Why

A member of a cluster can lose its log, its Raft core or its place in the cluster. Some of these states were silent: the node stayed up and answered with a misleading reason, or one wrong answer of a peer took a healthy node out for good.

## What Changes

- A node takes the answer of its peers that it was removed as true only when a majority of the other voters it knows give that answer.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cluster-membership`: one changed requirement.
