## 1. Tests first (red)

- [x] 1.1 A second token is refused until the end of the 24 hours and allowed from then on, with and without a cleanup.
- [x] 1.2 A token that was used stays refused after the row is gone.
- [x] 1.3 One of several requests at the same time gets the ID that is free again, also with a stale read.
- [x] 1.4 The cleanup keeps a row that was written again while it ran.
- [x] 1.5 Rows of earlier releases go.

## 2. Implementation

- [x] 2.1 The time in the row decides when a token is issued.
- [x] 2.2 The cleanup, in batches, only for rows that did not change.
- [x] 2.3 Guide: the table with all times.
