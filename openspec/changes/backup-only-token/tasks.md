## 1. Test

- [x] 1.1 The token makes a backup, and every other admin and SCIM route refuses it
- [x] 1.2 A reload without the line ends the token, and a new token needs no restart
- [x] 1.3 The configuration check refuses a token in place of its hash, and does not print it

## 2. Implementation

- [x] 2.1 `hearth backup token` and `security.backup.tokens`
- [x] 2.2 `POST /admin/backup` accepts the token
- [x] 2.3 Guides
