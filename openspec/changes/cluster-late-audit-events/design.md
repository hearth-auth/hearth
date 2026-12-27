## Context

`record_audit` and `audit::record::record` run after the change. In a cluster the event is a second write, and a leader can go away between the two. The change cannot be taken back at that point: other nodes have it, and the undo would need the leader too.

## Decisions

### 1. The node keeps the event

An event whose write fails as unavailable or with an unknown outcome goes into a row that only this node has (`put_node_local`). That write needs no leader. A full disk and all other errors are not kept: waiting does not help, and the caller hears of them as before.

The row holds what the event holds, in the same store as the audit log. No backup and no snapshot carries it. A snapshot install, which clears the store, leaves it.

A write that succeeds costs nothing more: no row is written before the first attempt.

A change can have many events, and without a leader each attempt lasts as long as a write may wait. When an attempt of a request fails after a second or more, the node keeps the events that the same request makes in the next second without an attempt. So such a change waits about once, not once for each event. The note stands in the write trace of the request: other requests, and work without a trace, always try. A long request tries again after the second.

An event without an attempt repeats the error of the attempt that failed. No write of it can land, so its row has a waiting time of zero. If the node cannot keep it, the node makes one attempt before it gives the event up. When that attempt waits in vain too, the request makes no more attempts for the next second.

### 2. The ID makes the second attempt safe

After an unknown outcome the event may be in the chain. The node that made the change chooses the ID, so the leader can look for it. It looks in the index of the actor, from one hour before the change on, to allow for clocks that differ. The write names the head of the chain that was read before the look (W7), so no event can come in between.

The index of a busy actor can hold many events. The leader looks through it before it takes the lock of the chain. Under the lock it looks only at the events that came since, and checks by their numbers that it saw all of them. If not, it looks through the index again.

The first attempt does not look for its ID: it carries the event of a request, and a look would cost every change. So the late write must not start while the first one can still land. The node waits for the write timeout, the grace of a forwarded call and two of the longest election timeouts. It measures that on the monotonic clock, from the moment at which it kept the event, and after a restart from the moment at which it found the row. The wall clock is not used, so a clock that is set back does not hold an event. The length of the wait is stored with the event, so that a shorter write timeout after a restart does not cut it.

After the wait the first write is over. A forwarded event ends with the deadline of its sender, which the leader checks after each read of the head and before each proposal. Its margin covers a leader that stood still for less than an election; one that stood still for longer is no longer the leader, and its proposal does not commit. A proposal that is already in the log names the head that it extends, so it is applied before the late write reads the head, or not at all. Two late attempts are safe without a wait, because each looks for the ID again when the head has moved.

### 3. Only a change that stays keeps its event

`append` does not keep an event. Callers use it that write the event before the change, or that take the change back when the event fails: operator tokens, disabled connectors, token exchange, the start of a large realm deletion, and removed sign-in methods, which repeat their event from a marker of their own. Registering a connector now records after the connector is stored.

An action whose failed event fails the request still answers with the error. Its event is kept, because the change was made. The rest of the change is done first, with all its events: an event that fails does not end the work half way. The caller reads the first error, but an error that says that a step was not done comes before one that says that an event is late. When the request is refused in any case, such as a code that was used before, the refusal is the answer, and the late event is only logged.

A recorder in the protocol layer runs after the change succeeded. Two events do not: an export writes its event before any data leaves, as `abuse-prevention` demands, and a prune that fails writes its event with `complete: false`, because it can have deleted a part.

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
- [The write of the change itself has an unknown outcome] → The node records nothing, although the change can be there. The caller reads the unknown outcome.
- [A row that the node cannot read] → It stays, takes one of the places, and is logged at `error` once per start. Deleting it would lose the event for good, and a newer version can perhaps read it.
- [Clocks that differ by more than an hour] → An event with an unknown outcome can be written twice.
