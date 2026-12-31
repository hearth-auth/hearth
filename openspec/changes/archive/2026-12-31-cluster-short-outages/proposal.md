## Why

A healthy cluster stopped for seconds in three everyday cases, and webhooks depended on the node that recorded the event.

- A follower that came back after a cut or a freeze started an election with a higher term. The healthy leader had to step down, and all nodes refused requests for 1 to 2.5 s.
- A step-down stopped the leader's heartbeats and waited for the election timeout. For about 4 s no node had a leader, and all of them refused reads. A graceful stop did not hand over at all.
- A write that waited on a follower for a new leader left out the old leader by its node ID. When the same node won again, the write waited until its time limit and failed.
- Every node of a cluster sent the webhook deliveries that a restart had left, so a receiver got them several times. An event recorded while the cluster could not take writes was not delivered.

## What Changes

- A node starts an election only after a majority of the voters, itself included, has answered that it has no leader. The node asks over a new peer RPC, `GetLeaderContact`.
- A leader that steps down keeps its heartbeats and asks followers that hold its whole log to start an election, over a new peer RPC, `TakeLeadership`.
- A leader that gets `SIGTERM` or `SIGINT` hands over in this way before it stops its peer server, for at most 5 s and at most half of `operational.shutdown_timeout_secs`.
- A forwarded write leaves out a leadership, which is a node and a term, not a node.
- A pending webhook delivery names the node that sends it. Every change of the delivery is a conditional write. The leader takes over the deliveries of a node that is gone.
- Seven gauges on `/metrics` show the leader, the term, the log and the silent voters.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cluster-consistency`: adds when a node may start an election, the hand-over before a stop (M1, taken over from the parked change `cluster-local-state-and-clock`), and one sender for each webhook delivery.

## Impact

- `proto/hearth/cluster/v1/raft.proto` and its generated code: two RPCs. A voter of a release without them does not hold back an election.
- `src/cluster/engine/{elections,step_down,forwarding,audited}.rs`, `src/cluster/{network,server,peer_identity}.rs`, `src/cli/serve.rs`.
- `src/webhook/`: the row of a pending delivery gains the field `owner`. Rows without it are read as before.
- No new config key and no new HTTP endpoint.
