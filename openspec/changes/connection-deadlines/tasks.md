## 1. Deadlines

- [x] 1.1 Test first: an unfinished JSON body on the backup routes is answered with `504`.
- [x] 1.2 Test first: a client that reads nothing is disconnected, and one that reads slowly is not.
- [x] 1.3 Test first: a slow download after a fast start arrives whole; one that stops is logged and does not look whole.

## 2. Probes

- [x] 2.1 Test first: the probes answer while other requests from the same address get `429`.
