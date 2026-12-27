## Context

`record_audit` and `audit::record::record` run after the change. In a cluster the event is a second write, and a leader can go away between the two. The change cannot be taken back at that point: other nodes have it, and the undo would need the leader too.

## Decisions

### 1. The node keeps the event

An event whose write fails as unavailable or with an unknown outcome goes into a row that only this node has (`put_node_local`). That write needs no leader. A full disk and all other errors are not kept: waiting does not help, and the caller hears of them as before.

The row holds what the event holds, in the same store as the audit log. No backup and no snapshot carries it. A snapshot install, which clears the store, leaves it.

A write that succeeds costs nothing more: no row is written before the first attempt.

### 2. The ID makes the second attempt safe

After an unknown outcome the event may be in the chain. The node that made the change chooses the ID, so the leader can look for it. It looks in the index of the actor, from one hour before the change on, to allow for clocks that differ. The write names the head of the chain that was read before the look (W7), so no event can come in between.

The index of a busy actor can hold many events. The leader looks through it before it takes the lock of the chain. Under the lock it looks only at the events that came since, and checks by their numbers that it saw all of them. If not, it looks through the index again.

### 3. Only a change that stays keeps its event

`append` does not keep an event. Callers use it that write the event before the change, or that take the change back when the event fails: operator tokens, disabled connectors, token exchange, the start of a large realm deletion, and removed sign-in methods, which repeat their event from a marker of their own. Registering a connector now records after the connector is stored.

An action whose failed event fails the request still answers with the error. Its event is kept, because the change was made.

### 4. One task writes the kept events

The server runs one task per node. It sends the kept events oldest first, one at a time, and removes a row after the leader's answer. A row that fails, or panics, stays and does not stop the rows after it. While nothing gets written, the pause between two rounds grows from 1 to 30 seconds. When nothing is kept, a round reads one flag.

A node keeps at most 10,000 events, and logs at `error` what it cannot keep.

## Alternatives considered

| Option | Verdict |
|---|---|
| Write the change and its event in one entry everywhere | Rejected for now: every change would need its rows as one write. Sign-ins, refreshes and imports already do it |
| A row before every change, removed after the event | Rejected: closes the gap of a node that dies in between, but costs two more synced writes for every change |
| An index of event IDs | Rejected: one more row for every event, for a case that happens around a change of the leader |

## Risks / Trade-offs

- [A node dies between the change and the event] → The event is lost. The caller got no answer, so nothing was confirmed.
- [A node with kept events never comes back] → Its events are lost. The guide says to let such a node run before it is replaced.
- [Clocks that differ by more than an hour] → An event with an unknown outcome can be written twice.
