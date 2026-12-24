## 1. Implementation

- [x] 1.1 Keep the claims of the successor, its key id and the time of the refresh in the grant record, in the same write that spends the token
- [x] 1.2 Sign the same successor again for a repeat within 10 seconds, after all checks of a refresh
- [x] 1.3 Store a repeat only while the grant and the session are unchanged
- [x] 1.4 Tests: a lost answer repeated on another node, 20 requests at once on three nodes, a revocation in between
- [x] 1.5 The cluster fault test accepts repeats with the same successor and refuses a second successor
