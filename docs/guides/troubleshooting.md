# Troubleshooting

This guide covers the most common errors operators encounter when running Hearth, with root cause and exact remediation steps for each.

The `curl` examples call the admin API. Every call needs two headers:

- `X-Realm-ID` names the realm that issued the token.
- `Authorization` carries an access token of an administrator of that realm. An operator creates a token
  for the system realm (`$SYSTEM_TOKEN`, `X-Realm-ID: 00000000-0000-0000-0000-000000000000`) in the
  console under **API Tokens**; see [System-realm tokens](./clustering.md#system-realm-tokens).

---

## Login failures

### "Invalid credentials"

**Symptoms:** Login attempt returns an error indicating the username or password is wrong.

**Root causes and checks:**

1. **Wrong realm.** Each realm is isolated. Confirm the login request targets the correct realm name in the URL (`/ui/realms/<realm-name>/login`). A user that exists in `acme` cannot log in through `other-realm`.

2. **User does not exist.** Check in the admin UI under **Users** for the target realm, or query via the API:
   ```bash
   curl -H "Authorization: Bearer <admin-token>" \
     -H "X-Realm-ID: <realm-id>" \
     "http://127.0.0.1:8420/admin/users?email=user@example.com"
   ```

3. **Password hash algorithm mismatch (post-migration).** Users migrated from Keycloak with PBKDF2-SHA256 credentials work natively — Hearth verifies PBKDF2-SHA256 without re-hashing. Users migrated from Auth0 with bcrypt credentials also work natively. If a user was imported with an unsupported hash algorithm the import report will have noted it, and that user will have no usable credential. The user must reset their password via the passwordless / magic-link flow.

4. **Account disabled.** A user with the status `USER_STATUS_DISABLED` cannot log in. Re-enable via the admin UI (`/ui/admin/realms/<realm>/users/<id>`) or the API:
   ```bash
   curl -X PATCH http://127.0.0.1:8420/admin/users/<user-id> \
     -H "Authorization: Bearer <admin-token>" \
     -H "X-Realm-ID: <realm-id>" \
     -H "Content-Type: application/json" \
     -d '{"status": "USER_STATUS_ACTIVE"}'
   ```

---

### "MFA required" / user locked out of MFA device

**Symptom:** A user has lost their TOTP app or recovery codes and cannot complete the MFA step.

**The user still has a recovery code:** the user signs in with it. On **Account → Authenticator app**, the user removes the lost app with another recovery code and sets up a new one. Where a second factor is required, the old app and the remaining codes work until the new app is confirmed.

**The user has nothing left** — in the admin console:
1. Make sure that the person is who they say they are.
2. Go to `/ui/admin/realms/<realm-name>/users/<user-id>`.
3. Click **Disable MFA** and confirm. This removes the authenticator app and the recovery codes, and ends the user's sessions.
4. The user signs in with the password. Where a second factor is required, Hearth asks for a new one at that sign-in.

The admin API has no route for this.

---

### "Realm suspended"

**Symptom:** All logins for a realm fail with a realm-suspended error.

**Cause:** A system-realm operator suspended the realm with
`POST /admin/realms/{id}/suspend`, usually as
an incident-response freeze. The realm's `realm_updated` audit events name who did it and
when (`previous_status` / `status` in the metadata).

**Remediation:** once the incident is closed, a system-realm admin
(`hearth.realm.admin` or `hearth.admin`) reinstates the realm:

```bash
curl -s -X POST \
  -H "Authorization: Bearer $SYSTEM_TOKEN" \
  -H "X-Realm-ID: $SYSTEM_REALM_ID" \
  http://127.0.0.1:8420/admin/realms/<realm-id>/unsuspend
```

Sessions revoked by the suspension stay revoked: users sign in again. Restarting Hearth or
reloading `hearth.yaml` does **not** clear a suspension, and `hearth.yaml` has no realm
`status:` key. An **Archived** realm is different: it was removed from `hearth.yaml`, and
reappearing there (not unsuspend, which answers `409`) brings it back: suspended if it was
suspended when it was archived, otherwise active.

---

### "Token expired" / refresh fails

**Symptom:** An access token is rejected with an expiry error; attempting a token refresh also fails.

**Root causes:**

- **Access token expired, no refresh token.** Access tokens are short-lived by design. The client application must implement the refresh token flow: exchange the refresh token at `POST /realms/<realm>/token` with `grant_type=refresh_token`. If the client did not store the refresh token, the user must re-authenticate.

- **Refresh token expired.** Refresh tokens have their own lifetime. Check the `token.refresh_token_ttl` value in your `hearth.yaml`:
  ```yaml
  token:
    refresh_token_ttl: "7d"   # the default
  ```
  If the user was inactive longer than the refresh lifetime, they must log in again.

- **Token revoked.** Sessions can be revoked via the admin API or by a logout event. The client must redirect the user to the login page.

- **Clock skew.** The server rejects tokens with `nbf` in the future. Ensure the server and client clocks are synchronized (NTP).

**Changing token lifetimes** — for one realm, set `realms.<name>.auth.token` and reload. The lifetimes for all realms need a restart:
```yaml
token:
  access_token_ttl: "15m"   # a number with s, m, h or d
  refresh_token_ttl: "7d"
```
To reload, run this on the host of the server, in the directory of `hearth.yaml` (or name the file with `--config`):
```bash
hearth config reload --config /etc/hearth/hearth.yaml
```
The command checks the file first. A file that does not pass sends no signal, and the command exits with an error. The command then waits up to a minute for the server and prints its answer. It exits 1 when the server did not load the file or could not apply a part of it. There is no remote reload: run the command or send the signal on the host, or use your service manager (`systemctl reload hearth`, `docker kill -s HUP <container>`).

A reload applies `realms`, `auth` and `email.branding`, and reads the TLS certificate, key and CRL files again. It does not apply other settings, nor `realms.<name>.web`. The log then names each changed setting that is **not in force** until you restart Hearth.

---

## Configuration issues

### Missing `hearth.yaml`

**Symptom:** Server refuses to start with `failed to read configuration file: No such file or directory`, or with a list of missing production settings that your file has.

**Cause:** Without `-c`, Hearth looks for `hearth.yaml` in the current working directory. When there is none, it uses the built-in defaults, and these do not start in production. A file named with `-c` must exist.

**Remediation:**
```bash
cp hearth.example.yaml hearth.yaml
# Edit hearth.yaml as needed, then:
./hearth serve
```

To use a config file at a non-default path:
```bash
./hearth serve -c /etc/hearth/hearth.yaml
```

**Validate a config file without starting the server:**
```bash
hearth config validate hearth.yaml
```
This command exits 0 on success and exits 1 with a detailed error list on failure.

---

### TLS certificate not found

**Symptom:** Server fails to start with a "TLS cert" or "no such file" error.

**Cause:** `server.tls_cert_path` or `server.tls_key_path` points to a file that does not exist, is not readable, or is not a valid PEM.

**Checks:**

1. Confirm the paths are correct and readable:
   ```bash
   ls -la /path/to/server.crt /path/to/server.key
   openssl x509 -in /path/to/server.crt -noout -subject -dates
   openssl rsa -in /path/to/server.key -check -noout
   ```

2. Both fields must be set together — setting one without the other is a validation error:
   ```yaml
   server:
     tls_cert_path: /etc/hearth/tls/server.crt
     tls_key_path:  /etc/hearth/tls/server.key
   ```

3. Run `hearth config validate hearth.yaml` — it catches the missing-pair case and reports the field name.

4. The process user must have read access to both files:
   ```bash
   sudo -u hearth cat /etc/hearth/tls/server.key > /dev/null
   ```

---

### Email transport not sending

**Symptom:** Verification emails, magic links, or invitation emails are never received.

**Step 1 — Check the configured transport.**

The default transport is `log`, which delivers no email. In production Hearth does not start with it, unless `email.allow_log_transport_in_production` is `true`. Confirm you have configured a real transport:
```yaml
email:
  transport: smtp   # or sendgrid, postmark, mailgun, mailtrap
  from: "Hearth <noreply@example.com>"
  smtp:
    host: smtp.example.com
    port: 587
```

**Step 2 — Validate the config.**
```bash
hearth config validate hearth.yaml
```
This checks that required API keys and SMTP credentials are present.

**Step 3 — Watch the logs.** On `transport: log`, each email appears at `WARN` level. Its text is in the log in dev mode only:
```bash
./hearth serve 2>&1 | grep -i "email\|verification\|magic"
```

**Step 4 — Test the SMTP connection manually:**
```bash
openssl s_client -connect smtp.example.com:587 -starttls smtp
```

**Step 5 — Check spam folders and envelope addresses.** Ensure `email.from` is set to an address your provider accepts as a sender.

---

### The first second factor cannot be set up

**Symptom:** After the password, the page asks for a code sent by email, and no code arrives.

Somebody who proved only a password enters a mailed code before the first TOTP or passkey. Repair the mail delivery with the steps above, and check that the address of the account is right. An administrator can change it on the user's edit page. If you cannot repair the mail now, set `email.transport: log` with `email.allow_log_transport_in_production: true` and restart: Hearth then asks for no code.

---

### Port already in use

**Symptom:** Server exits immediately with "address already in use" or `EADDRINUSE`.

**Cause:** Another process is bound to `127.0.0.1:8420` (the default).

**Check what is using the port:**
```bash
ss -tlnp | grep 8420
lsof -i :8420
```

**Remediation — change the bind port:**
```yaml
server:
  port: 9000
  bind_address: "0.0.0.0"   # or keep 127.0.0.1
```
Or override on the command line:
```bash
hearth serve --port 9000 --bind 0.0.0.0
```

---

## Storage issues

### WAL corruption on startup

**Symptom:** Server refuses to start with a WAL CRC error or "corrupt record" message.

**Root cause:** The WAL tail is incomplete — typically from an unclean shutdown (power loss, `kill -9`) where the final write was not fully flushed.

**Hearth's recovery behavior:**
- The WAL replayer discards any trailing record whose CRC does not match. Writes are atomic at the record level.
- In most unclean-shutdown scenarios the server will replay cleanly and the potentially-incomplete tail record is automatically dropped.
- If the server still fails to start after an unclean shutdown, the WAL may have a more severe corruption.

**Recovery procedure:**

1. **Take a backup first.**
   ```bash
   cp -a /var/lib/hearth /var/lib/hearth.bak-$(date +%Y%m%d%H%M%S)
   ```

2. **Attempt a normal start** — Hearth skips tail-corrupt records automatically.

3. **If startup still fails,** inspect logs for the specific error. If the corruption is in the middle of the WAL (not just the tail), contact the Hearth project for recovery tooling. Do not delete `hearth.wal` without understanding which records will be lost.

4. **Prevent recurrence:** ensure `storage.fsync: true` (the default) and that the filesystem is not mounted `nobarrier`.

---

### Storage path permissions

**Symptom:** Server exits with "permission denied" accessing the data directory.

**Required permissions:**
- The Hearth process user must have **read + write + execute** on the data directory itself.
- The data directory should not be world-readable (`chmod 700 /var/lib/hearth`).

**Remediation:**
```bash
chown -R hearth:hearth /var/lib/hearth
chmod 700 /var/lib/hearth
```

Verify the process user can actually write:
```bash
sudo -u hearth touch /var/lib/hearth/.write-test && echo ok
```

---

## SDK / integration issues

### CORS errors

**Symptom:** Browser console shows `Access-Control-Allow-Origin` errors when your SPA calls Hearth endpoints.

**Cause:** Hearth answers a browser on another origin only when the client it signs in with lists that origin. The list is `cors_origins` of the client. For a client that `hearth.yaml` declares, set it there and reload; the admin API answers `409` for such a client. For any other client, use the admin API:

```bash
curl -X PATCH http://127.0.0.1:8420/admin/applications/<client-id> \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "X-Realm-ID: <realm-uuid>" \
  -H "Content-Type: application/json" \
  -d '{"cors_origins": ["https://app.example.com"]}'
```

It covers `/token`, `/revoke`, `/introspect` and `/device_authorization`, at the root and under `/realms/{realm_name}`.

**Do not use `*` as an allowed origin** in production — Hearth does not support wildcard origins because doing so would allow any site to make authenticated cross-origin requests.

---

### JWT signature verification failure

**Symptom:** Your application's JWT library rejects tokens from Hearth with a signature verification error even when the token looks valid.

**Common causes:**

1. **Wrong JWKS URL.** Each realm has its own keys. The JWKS endpoint is:
   ```
   GET /realms/<realm>/.well-known/jwks.json
   ```
   The address without a realm (`/.well-known/jwks.json`) does not hold the keys of your realms.
   Some libraries default to an incorrect path. Confirm by fetching it directly:
   ```bash
   curl http://127.0.0.1:8420/realms/<realm>/.well-known/jwks.json
   ```

2. **Stale cached keys after key rotation.** Hearth rotates signing keys per-realm. If your application caches the JWKS document indefinitely it will hold a stale public key. Configure your JWT library to honor the `Cache-Control` header or set a short TTL (5–15 minutes) on the JWKS cache.

3. **Algorithm mismatch.** Hearth signs tokens with **Ed25519** by default. Some libraries require explicit algorithm allow-listing. Ensure `EdDSA` (or `Ed25519`) is in your allowed list. If your OIDC relying-party library can only verify **ID tokens** signed RS256, register the client with `id_token_signed_response_alg: RS256` (admin API, console, `hearth.yaml`, or Dynamic Client Registration, where RS256 is already the default) — access tokens stay EdDSA either way.

4. **Issuer mismatch.** The `iss` claim in the token is `<oidc.issuer>/realms/<realm>`, for example `https://auth.example.com/realms/acme`. Ensure your library's expected issuer matches exactly (scheme, host, port, no trailing slash):
   ```yaml
   oidc:
     issuer: "https://auth.example.com"
   ```

---

### Redirect URI mismatch

**Symptom:** The authorization request ends on a Hearth page with `invalid redirect_uri` (`400`).

**Cause:** The `redirect_uri` parameter in the authorization request does not exactly match any URI registered on the OAuth application. (The port is ignored only for a registered `http://127.0.0.1` or `http://[::1]` address.)

**Remediation:**

1. Go to the admin UI: `/ui/admin/realms/<realm>/applications/<client-id>/edit`. For an application that `hearth.yaml` declares, change `redirect_uris` in the file and reload instead.
2. Add or correct the redirect URI in the **Redirect URIs** field. The match is exact — trailing slashes, schemes (`http` vs `https`), and ports must match character-for-character.
3. Save changes.

**Common pitfalls:**
- `http://localhost:3000/callback` and `http://localhost:3000/callback/` are different URIs.
- `http://` and `https://` are different schemes — use HTTPS in production.
- Port number in URI must match what the browser actually sends.

To inspect the registered URIs for an application via the API:
```bash
curl -H "Authorization: Bearer <admin-token>" \
  -H "X-Realm-ID: <realm-id>" \
  http://127.0.0.1:8420/admin/applications/<client-id>
```

Look at the `redirect_uris` array in the response.
