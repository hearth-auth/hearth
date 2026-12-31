## 1. Tests first (red)

- [x] 1.1 `tests/sign_out_ends_apps.rs`: each way to end a sign-in against its apps, another browser and the notices; one app alone; a new sign-in in the same browser.
- [x] 1.2 `src/identity/engine/tests/access_cut_races.rs`: an app opened while its sign-in ends; a second write that fails.

## 2. Implementation

- [x] 2.1 One function ends a sign-in with its apps; the session limit, a revoked session, a sign-out and RP-initiated logout use it.
- [x] 2.2 A new sign-in in the same browser takes over the apps, on every sign-in page.
- [x] 2.3 The separate rows that linked an app to its browser are no longer written.
- [x] 2.4 Guides: `api-reference.md`, `admin-api.md`.

- [ ] Compare the requirements with the code again before the archive: the check of 2026-12-31 left a point open
