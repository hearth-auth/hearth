## 1. Chain order

- [x] 1.1 Check, export and restore in the order of the sequence numbers, with tests for a clock set back one hour and forward one year
- [x] 1.2 Tests: an event that is changed, removed, doubled or moved to another number is found, with and without a clock step
- [x] 1.3 The check runs beside writes, one check per realm at a time

## 2. Retention

- [x] 2.1 Remove events from the beginning of the sequence only, by age and by count
- [x] 2.2 Name the two limits in `docs/guides/auditing.md`
- [x] 2.3 A retention that reaches back before 1970 removes nothing, a retention of more than 36,500 days is refused, and one failing realm does not stop the others
