## 1. Tests first (red)

- [x] 1.1 `tests/second_factor_lock_on_every_node.rs`: wrong codes spread over a cluster of three; the lock counts from the last wrong code; a guess on another node in the same moment.

## 2. Implementation

- [x] 2.1 One stored count per user, written with a condition.
- [x] 2.2 The clean-up forgets a count below the limit after a day.

## 3. Close-out

- [x] 3.1 The consistency document and the two guides.
