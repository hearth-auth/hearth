## 1. Deadlines

- [x] 1.1 Test first: an unfinished JSON body on the backup routes is answered with `504`.
- [x] 1.2 Test first: a client that reads nothing is disconnected, and one that reads slowly is not.
- [x] 1.3 Test first: a slow download after a fast start arrives whole; one that stops is logged and does not look whole.
- [x] 1.4 Test first: an idle HTTP/2 connection is closed although it answers pings; a stream, a pause and an event stream keep theirs.

## 2. Probes

- [x] 2.1 Test first: the probes answer while other requests from the same address get `429`.

- [x] Compare the requirements with the code again before the archive: the text says that the request shaper counts in a sliding window, and the code counts in a fixed one-second window
