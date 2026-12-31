## ADDED Requirements

### Requirement: A request for a password link does not wait for the account
When a person asks for a mail with a password link, the answer SHALL NOT wait for the lookup of the account. The lookup, the token and the mail SHALL follow off the request path, so that the time of the answer does not depend on whether the address has an account. The same SHALL hold for a sign-in link.

#### Scenario: Known and unknown address
- **WHEN** somebody asks for a password link, once for an address with an account and once for an address without one
- **THEN** both requests get the same answer, and neither waits for the lookup

### Requirement: Counters of attempts are bounded in memory
Each in-memory map that counts sign-in failures by address, registrations by address or by email address, and requests for a sign-in link or a password reset by email address SHALL hold at most 100 000 entries. When a map is full, the entries that expire first SHALL be dropped.

#### Scenario: A flood of new addresses
- **WHEN** sign-ins fail from more than 100 000 different addresses
- **THEN** the server holds at most 100 000 counters for them

## MODIFIED Requirements

### Requirement: A-16 CAPTCHA-of-last-resort challenge
The server SHALL count failed authentications per IP and SHALL put an IP into a challenge state for `challenge_ttl_secs` once `challenge_threshold` failures occur inside `window_secs`. Only a solved CAPTCHA, or the end of `challenge_ttl_secs`, SHALL return the IP to `Allow`. A successful sign-in SHALL neither end the challenge state nor set the count back, and a failure in a later window SHALL NOT end it.

A challenge by A-3 or A-16 SHALL be answered as follows:

| CAPTCHA provider | Login page (UI) | API sign-in endpoint |
|---|---|---|
| Configured | The login page again, with the provider's widget at `<!-- captcha-widget-slot -->` | `403` with `error_code: "HEARTH_ABUSE_CHALLENGE_REQUIRED"` and no other detail |
| Not configured | The generic sign-in failure page, as for a wrong password | `429` with `error_code: "HEARTH_RATE_LIMITED"` and `Retry-After` |

- Without a provider, `Retry-After` SHALL be the seconds left until the guard's window ends, rounded up, and at least `1`.
- Neither response SHALL say which guard or which dimension fired.
- A UI caller whose IP is in the challenge state SHALL see the widget on the login page it loads.
- A challenged request MAY carry a CAPTCHA token: the provider's form field on the login form, or the optional `captcha_token` body field on a JSON endpoint. A token the provider verifies SHALL let that attempt continue and SHALL clear the IP's challenge state. A token that fails verification SHALL count as a failed attempt and SHALL get the challenge response again.
- Every challenge SHALL write an `AbuseDetected` audit event with metadata `ip`, `username` (when the endpoint has one), `guard` (`a3` or `a16`) and `surface` (`ui` or `api`). At most one event SHALL be written per guard, IP and username per window.
- The guards SHALL run before any credential work: before Argon2, before a passkey assertion is checked, and before a magic-link email is built. A failed passkey assertion SHALL count as a failed attempt. A magic-link request SHALL NOT count as one.

| Key (`security.captcha.*`) | Default | Meaning |
|-----|---------|---------|
| `provider` | none; required | CAPTCHA provider (`turnstile`); a `security.captcha` block without it does not parse |
| `challenge_threshold` | absent | Failures per window before a challenge; required to enable the store |
| `window_secs` | `60` | Window for counting failures |
| `challenge_ttl_secs` | `1800` | How long the challenge state lasts |

When `challenge_threshold` is absent the store SHALL be disabled and every check SHALL return `Allow` (fail-open).

#### Scenario: A hot IP keeps guessing
- **WHEN** an IP reaches `challenge_threshold` failed logins inside `window_secs`
- **THEN** its next API attempt receives `403` with `HEARTH_ABUSE_CHALLENGE_REQUIRED`
- **AND** its next UI attempt is shown the CAPTCHA widget

#### Scenario: A guess after the window
- **WHEN** an IP is in the challenge state, `window_secs` have passed and `challenge_ttl_secs` have not, and one more sign-in fails
- **THEN** the IP stays in the challenge state

#### Scenario: A sign-in with an account of one's own
- **WHEN** an IP has `challenge_threshold - 1` failures inside `window_secs`, signs in successfully with one account, and fails once more in that window
- **THEN** the IP is in the challenge state

#### Scenario: The challenge is solved
- **WHEN** the IP solves the CAPTCHA
- **THEN** its state returns to `Allow`

#### Scenario: A challenged caller is told to solve a challenge
- **WHEN** an IP in the challenge state makes an API sign-in attempt, and then loads the UI login page
- **THEN** the API attempt receives `403` with `HEARTH_ABUSE_CHALLENGE_REQUIRED`
- **AND** the login page carries the CAPTCHA widget at `<!-- captcha-widget-slot -->`

#### Scenario: A solved CAPTCHA lets the sign-in continue
- **WHEN** a challenged caller submits the login form, or a JSON sign-in request, with a token the provider verifies
- **THEN** the attempt continues to the credential check
- **AND** the IP's challenge state is cleared

#### Scenario: A wrong CAPTCHA token counts as a failure
- **WHEN** a challenged caller submits a token the provider rejects
- **THEN** the caller gets the challenge response again
- **AND** the attempt counts as a failed attempt for the IP

#### Scenario: Without a provider, the API answers with a timed lockout
- **WHEN** no CAPTCHA provider is configured and the detector challenges an API sign-in request
- **THEN** the response is `429` with `error_code: "HEARTH_RATE_LIMITED"`
- **AND** `Retry-After` is the whole seconds left in the detector's window, at least `1`

#### Scenario: Failed passkey sign-ins count
- **WHEN** an IP reaches `challenge_threshold` failed passkey assertions inside `window_secs`
- **THEN** its next passkey sign-in completion is challenged before the assertion is checked

### Requirement: A-30 Backup and export hardening
Every data-export endpoint (`POST /admin/backup`, `GET /admin/users/export`, `GET /ui/admin/realms/{realm}/audit/export`, the user export of the admin console) and `POST /admin/backup/restore` SHALL require the caller's token, or the account of a console session, to carry `hearth.export` in addition to an admin permission (`hearth.admin`, or the sub-admin permission the endpoint accepts). A missing permission SHALL answer `403 Forbidden`. A backup token is the exception for `POST /admin/backup` (see "Backup-only token").

- **Restore and system-wide backup.** Every backup restore, and every backup export by a system-realm caller, SHALL require `hearth.admin` itself; a sub-admin holding `hearth.export` SHALL receive `403`.
- **Seeding.** `hearth.export` SHALL be seeded in every realm and included in the `realm.admin` role by default.
- **Rate limit.** Exports SHALL be limited to 10 per user per hour (`security.backup.export_rate_limit`), counted per user or per backup token and not per IP, for the REST API and the admin console together. Over the limit the response SHALL be `429 Too Many Requests`. The checks of the caller's permissions SHALL run first, so a caller without them sees `403`, never `429`, and spends no quota. A `POST /admin/backup` that names a realm that the caller may not export SHALL answer `403` and SHALL spend no quota.
- **Restore signature.** A backup manifest SHALL carry `detached_signature_b64`, a base64url Ed25519 signature over the manifest's canonical bytes (the manifest JSON without that field and without whitespace between its tokens). The check SHALL take these bytes from the text in the archive, so an archive that an earlier release of the same archive format signed SHALL verify, and a manifest with a member that was added, removed or changed after signing SHALL NOT, also when this release does not know the member. `security.backup.verify_key` SHALL hold the base64url-encoded 32-byte Ed25519 public key. A refused restore over HTTP SHALL answer `400` with `error` = `missing_manifest_signature` or `invalid_manifest_signature`, and the CLI SHALL exit `2`. Nothing SHALL override a configured key, and the CLI SHALL refuse `--skip-verify` alongside one. When no key is configured, restore SHALL be refused outside dev mode with `error` = `backup_verify_key_not_configured` over HTTP; the HTTP route SHALL have no override, the CLI SHALL accept `--allow-unsigned` as an explicit opt-in, and a `--dev` server SHALL restore with a warning. Both restore paths SHALL import from one private, unlinked copy of the archive, so the bytes imported are the bytes verified. `hearth backup create --sign-key <key.pem>` and `hearth backup sign` SHALL sign the canonical bytes, and `hearth backup keygen` SHALL generate a signing key.
- **Watermark.** Every export that passes these checks SHALL emit a `RealmExportWatermarked` audit event before any export data is produced, with `action` `realm_export_watermarked`, `resource_type` `export`, `resource_id` a unique export UUID, `metadata.export_id` the same UUID, `metadata.export_type` `backup`, `users` or `audit`, and `metadata.realm_slug` when a realm filter was applied or the export comes from the admin console.

| Control | Failure mode |
|---------|--------------|
| `hearth.export` permission check | Fail-closed (`403`) |
| Per-export rate limit | Fail-closed (`429`) |
| Restore signature verification | Fail-closed (`400`) |
| Watermark emit failure | Fail-open (logged only) |

#### Scenario: A token without the export permission
- **WHEN** a token with `hearth.admin` but without `hearth.export` calls `POST /admin/backup`
- **THEN** the response is `403` and no export quota is spent

#### Scenario: A backup of a realm that is not the caller's
- **WHEN** an administrator of one realm calls `POST /admin/backup` with the name of another realm
- **THEN** the response is `403` and no export quota is spent

#### Scenario: The eleventh export in an hour
- **WHEN** one user makes an eleventh export inside one hour
- **THEN** the response is `429`

#### Scenario: Unsigned archive with a configured key
- **WHEN** `security.backup.verify_key` is set and an archive without a signature is restored over HTTP
- **THEN** the response is `400` with `error` = `missing_manifest_signature`

#### Scenario: An archive that an earlier release signed
- **WHEN** an archive that release 4.18.7 signed is restored with the matching verify key
- **THEN** the signature verifies and the restore runs

#### Scenario: A member added to a signed manifest
- **WHEN** a member is added to the manifest of a signed archive, with any value and also one unknown to this release
- **THEN** the restore is refused as `invalid_manifest_signature`

### Requirement: A new sign-in replaces the one in the same browser
When the same user signs in again in a browser that still holds a live session, the new sign-in SHALL replace the old one, and the app sessions opened from the old one SHALL belong to the new one. When another user signs in, or the same person signs in to another realm, the old sign-in SHALL end with its apps. The old sign-in SHALL stay as it is until all steps of the new one are done, required actions included.

This SHALL also hold when the old sign-in has run out but an app opened from it is still signed in, and when the browser sends a sign-in that another one has already replaced: the sign-in that is current in that browser then takes its place. A new sign-in SHALL close a required action that is still open in the same browser. When the provider posts its answer (SAML and Apple), the browser does not send its session cookie along; the session in which the sign-in began SHALL then count as the old one.

When an app or a device approval needs a second factor that the user holds and the realm offers, and the sign-in did not prove it, Hearth SHALL end the browser session, so that the next request asks for a sign-in, and SHALL keep the other apps signed in. A request with `prompt=none` SHALL leave the browser session as it is.

#### Scenario: The user confirms a sign-in
- **WHEN** a user opened an app and signs in again in the same browser
- **THEN** the app stays signed in
- **AND** a later sign-out ends it

#### Scenario: Another user signs in
- **WHEN** another user signs in in the same browser
- **THEN** the apps that the first user opened from it are signed out

#### Scenario: Another user signs in through a SAML provider
- **WHEN** a browser that holds the session of one user starts a SAML sign-in, and the assertion names another user
- **THEN** the session of the first user ends

#### Scenario: The sign-in ran out before the app
- **WHEN** a sign-in has run out, an app opened from it is still signed in, and another user signs in in the same browser
- **THEN** the app is signed out

#### Scenario: The sign-in page is sent twice
- **WHEN** a browser sends the sign-in page twice with the same old sign-in, and the user signs out afterwards
- **THEN** the apps of the old sign-in are signed out

#### Scenario: A required action in another tab
- **WHEN** one user has a required action open in one tab and another user signs in in a second tab
- **THEN** the first tab signs nobody in, and the browser stays with the second user

#### Scenario: A sign-in that is not finished
- **WHEN** a user who is signed in starts another sign-in in the same browser and has not yet done its required action
- **THEN** the old sign-in and its apps stay signed in

#### Scenario: An app needs a second factor
- **WHEN** a user who holds a second factor signed in without it and opens an app that needs one
- **THEN** the browser session ends, and the apps opened from it stay signed in
