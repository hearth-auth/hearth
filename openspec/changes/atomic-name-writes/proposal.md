## Why

Realm and organization records, their unique names and the session limit were checked first and written later, protected only by a lock inside one process. Requests on two nodes, and for some of them on one node, could undo a suspension, give one name to two realms, or store more sessions than the limit. Renaming a realm did not check whether the name was in use.

## What Changes

- A change of a realm or an organization applies to the record as it is at the moment of the write. If the record changed since it was read, the change is applied again to the new record.
- A realm name and an organization slug have one owner. **BREAKING**: renaming a realm to a name in use answers "duplicate". Deleting a realm or an organization frees only a name that belongs to it.
- The session limit is decided in the same write that stores the session.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: requirements next to A-18 and A-28.
