## Context

openraft 0.9.25 has no PreVote and no targeted transfer. A node whose leader lease ends raises its term and asks for votes. A voter with an older term adopts the higher one, also when it refuses the vote, and a leader that sees a higher term steps down.

## Decisions

### 1. Ask before an election

Elections by timeout are off in openraft (`enable_elect: false`). A task on each node (`Elections`) checks four times a second whether the node has a leader. If not, it asks every other voter. It switches the elections on when a majority of each voter configuration, itself included, has no leader, and off again when that ends.

- A leader has a leader (itself) while a quorum acknowledged it in the last 3 s and it does not step down.
- A follower has one while it heard in the last 3 s from a leader whose own quorum acknowledgement was at most 3 s old.
- No answer counts as "has a leader". The election then needs the quorum that a vote needs anyway, so asking takes no availability away.
- `Unimplemented`, the answer of a release without the RPC, counts as "has no leader". Such a voter campaigns without asking too, and must not block the others.

The check decides only when a node may campaign. The vote itself, and with it the safety of Raft, is unchanged.

### 2. A hand-over that does not wait for a timeout

The stepping-down leader takes no new proposals, so its log stops growing. It keeps its heartbeats, so the followers keep their lease and serve reads. It asks voters that hold its whole log to campaign, the one that answered it last first. A follower with a valid lease refuses a vote for another node, so the leader asks as many followers as a quorum needs beside itself. Their higher term ends the leadership, and so the leader's own lease. Then it asks only one of them again, the one with the highest ID: that node now gets the votes of the others and of the old leader. Votes of one term are ordered by node ID, so when one of them has won already, it is this one, and a leader ignores the call. Two nodes that campaign in turn would undo each other, and the cluster would wait for the 3 s lease. When nobody leads after 300 ms, it asks the next one, also a voter that it did not ask before, and waits twice as long each time. The first candidate gets two tries and each later one gets one more than the one before it: each try of the others can have raised the term once, and a candidate learns that only from a lost election. While it still leads itself, it starts again with voters that it has not asked. Changes of the membership are refused during a hand-over.

The new leader sends five heartbeats in its first 250 ms, so that the others get in contact with it before their read gate closes.

### 3. The peer server outlives the hand-over

The peer server had the shutdown signal of the HTTP server. It now stops after the HTTP drain and the hand-over.

### 4. One owner for each webhook delivery

The node that records an event stores the pending delivery with its own node ID and sends it. A node resumes only its own rows. A row that is 180 s overdue belongs to a node that is gone: the leader claims it with a conditional write. An owner that is alive renews its row after 60 s. After each attempt the owner writes the result on the condition that the row did not change, and stops when it did.

A delivery stays at-least-once: a node that dies between the request and the write of its result leaves the row, and another attempt follows.

## Risks

- A network that lets a node reach the leader but not the majority, or the other way round, delays an election until the answers agree. A follower that the leader cannot reach, while it reaches the others itself, stays out of contact and answers `503` until the network is whole; the others go on. The follower rule above asks for a fresh quorum acknowledgement for this reason: a leader without a quorum holds nobody back.
- A follower that is asked to take over does not wait for its own lease. With five voters, a leader that asks two of them, and loses both and a third within one heartbeat, can tell the last follower for up to 2 s longer than R2 says that it is in contact.
- A dead voter that is asked costs nothing or the 1 s limit of the call, and the next voter is asked. A voter that accepts and dies then costs one round more.
- An event is lost when its node dies before the row is stored. The audit event itself is not.
