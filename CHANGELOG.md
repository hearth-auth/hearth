# Changelog

All notable changes to Hearth will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). See [VERSIONING.md](VERSIONING.md) for the SemVer policy, support window, and deprecation rules.

## [Unreleased]

### Fixed

- **Cluster:** a leader that is stopped, or asked to hand over, while a write is under way waits for that write first. Before, it could ask a node that did not hold the write yet; that node won no election, and the other nodes could answer `503` for some seconds.

## [7.0.0] — 2027-01-01

### Added

- **Admin console:** an administrator can turn off e-mail codes for one user who no longer gets them. Hearth then asks this user for no code and no new set-up, and the audit log names the administrator. The action `ENROLL_EMAIL_OTP` brings the codes back. See [Turn off email codes for one user](docs/guides/required-actions.md#turn-off-email-codes-for-one-user).
- **Account page:** after a user adds an authenticator app or a passkey, the page offers to sign out the other devices.
- After a sign-in without a passkey, the hosted pages offer to create one ("Create a passkey" or "Not now"). `passkey_prompt` (`every_login`, `interval`, `off`) and `passkey_prompt_interval_days` in `hearth.yaml` set how often, under `auth` for the server and under `realms.<name>.auth` for a realm. The default is `every_login`: set `passkey_prompt: "off"` to keep the sign-in as it was. The counter `hearth_passkey_prompt_total` shows how users answer. (#1275)
- The sign-in page has an **Email me a sign-in link** form in every realm that allows `magic_link`. The answer is the same whether or not the address has an account. (#1275)
- A magic link brings the person back to the application. The sign-in page keeps the application through the mail, and `POST /v1/{realm}/auth/magic-link` takes an optional `return_to`, an authorization URL of the realm. SDKs: `requestMagicLink(email, { returnTo })` (TypeScript), `request_magic_link(email, return_to=...)` (Python) and `RequestMagicLinkTo` (Go). (#1275)
- People can join a realm without passwords. An invitation and the administrator's set-password email ask for no password there: the person proves the address and then sets up a passkey, or signs in at once where `magic_link` is allowed. (#1275)
- After the password, a person with an authenticator app and a passkey chooses which one to use. At the first set-up, a realm that allows both offers both. (#1275)
- The sign-in page takes `login_hint`, also from the authorization request of an application, and fills in the email address. (#1275)
- With `webauthn_attestation.allow_none: false`, Hearth asks the browser for an attestation, and security keys that sign with the certificate of their maker (`packed`) or with `fido-u2f` can be registered. No such key could be registered before. Hearth does not check who issued the certificate: the setting does not prove the maker of the key. (#1275)
- The account page links to the connected apps and to the linked accounts. (#1275)
- `security.rate_limiting.registration_per_hour`: registrations per hour from one source address. The default stays 10, `0` disables the limit. (#1275)
- `hearth config validate` and the server start check the files of `email.templates_dir`. The file names and the variables of each mail are in the configuration reference. The reset and magic-link templates get a new variable `expires_in`, and the welcome template gets `signs_in`. (#1275)
- `hearth config validate` and the server start warn when a realm lets people register and also has a required user attribute without `ask_user`, because no page can ask for the attribute, and when a realm that allows only passkeys has no `webauthn` in `mfa_methods`. (#1275)
- When an app asks for a new sign-in (`prompt=login` or `max_age`) and the user picks an outside provider, Hearth passes the demand on: `prompt=login` and `max_age` to an OIDC provider, `prompt=select_account` and a request for `auth_time` to Google, `ForceAuthn="true"` to a SAML provider. It then checks the provider's `auth_time` or `AuthnInstant`. If the sign-in there is too old, or the provider does not say when it was, the user returns to the login page, which says so (new error code `HEARTH_FEDERATION_SIGN_IN_NOT_FRESH`; audit reason `not_fresh` for SAML). (#1275)
- `login_failed` is recorded for a right password, passkey or link whose account gets no session: `metadata.reason` is `account_disabled`, `account_unverified` or `access_ended`. (#1275)
- The settings page of the admin console (`/ui/admin/settings`) has a form that sends a test email. The route existed, but no page offered it. (#1275)
- `GET /admin/audit`, the audit page of the admin console, its export and its events API take the filters `agent_id` and `tool`. `agent_id` finds every event that names the agent: changes to it, approvals, tool calls, and token exchanges in which it acted or stands anywhere in the delegation chain. (#1275)
- `ask_user: true` on a required user attribute in `attribute_definitions` creates the account of a new user who lacks the value, and asks the user for it at the first sign-in, on `/required-action/COMPLETE_PROFILE`. The new required action `COMPLETE_PROFILE` can also be assigned to existing users. (#1270)
- Device cookies (`security.device_cookies.*`, on by default). A completed sign-in on the hosted pages sets `__Host-hearth_device_<realm-id>`. Later password attempts for that account from that browser are hashed first when the server is busy, and the account lockout does not refuse them. Limits per node: 5 wrong passwords in the lifetime of a cookie (`max_failures`), and 10 password checks per account in 15 minutes. After a password change the lockout applies again until the next completed sign-in. (#1279)
- `security.captcha.kdf_pressure` (default `true`). With a CAPTCHA provider configured, sign-in form attempts from unknown browsers are challenged while password hashing is overloaded. The audit event is `AbuseDetected` with `guard: "a54"`, once per realm and window. (#1279)
- Config keys `security.password.kdf.trusted_max_queue_wait_ms` (2500), `pressure_window_secs` (10) and `nice` (10): the longer queue wait of a known device, how long a shed sign-in counts as pressure, and the lower CPU priority of the hashing threads on Linux. (#1279)
- Metrics `hearth_kdf_pressure` and `hearth_kdf_trusted_admitted_total`. (#1279)
- `verification_uri_complete` in the device authorization answer. The device page fills in the code from that link, and takes a code in any case, with spaces or dashes. (#1272)
- `login_hint` in plain, pushed and signed authorization requests reaches the sign-in page, and discovery lists `prompt_values_supported`. (#1272)
- The introspection answer of an exchanged token names the acting app in `act`. (#1272)
- Dynamic registration keeps `post_logout_redirect_uris`, `backchannel_logout_uri` and `frontchannel_logout_uri`. (#1272)
- Discovery says that front-channel logout works. (#1272)
- REST routes for the members and the invitations of an organization: `GET` and `POST /admin/organizations/{id}/members`, `PATCH` and `DELETE /admin/organizations/{id}/members/{user_id}`, `GET` and `POST /admin/organizations/{id}/invitations`, `DELETE /admin/organizations/{id}/invitations/{invitation_id}`. (#1258)
- `POST` and `PATCH /admin/roles` take `scope_kind`: `realm` (the default), `organization` or `any`. (#1258)
- The answers of the admin API with an application hold `trust_level`, `require_consent`, `backchannel_logout_uri`, `frontchannel_logout_uri`, `post_logout_redirect_uris`, `slug` and `declared_scopes`. (#1258)
- `realms.<name>.seed_users[].attributes` in `hearth.yaml`. A realm with a required attribute can have seed users now. (#1258)
- The user list of the console exports the selected users as CSV and gives them a role. (#1258)
- The dashboard links to the guided setup while no realm exists. (#1258)
- The admin console manages agents: a list for each realm, a page for each agent, and buttons to suspend, reactivate and revoke it, to give it a new secret and to delete it. The applications page links to them, and the console links to the approvals that wait. (#1276)
- An approval request works with a token for a registered resource server, and for a third-party app that acts for a user. For such an app the request has `client_id` and no `agent_id`. (#1276)
- Hearth sends the user a mail when a request waits for approval, and the account page shows how many wait. (#1276)
- Agents issue, narrow, check and revoke agent access tokens, and issue and consume transaction tokens, with their own login instead of an administrator's token. (#1276)
- `agent_auth.requests_per_minute` sets the request limit of an agent. The default stays 1,000. (#1276)
- `dpop_bound_access_tokens` on an agent: it must prove its key (DPoP) for every token, as an application already can. (#1276)
- A backup holds the trust policies of a realm. (#1276)
- A guide for MCP servers and agents: how to protect an MCP server with Hearth and how an agent acts for a user. (#1276)
- `security.login_providers.allowed_networks` and `security.login_providers.ca_file`: let Hearth call identity providers inside named private networks, and trust a company certificate authority for these calls. Empty by default. Webhooks and logout notices stay limited to public addresses. (#1267)
- OIDC providers: ID tokens signed with `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512` and `EdDSA` are accepted, besides `RS256`. (#1267)
- `hearth config validate`, the start and a reload warn about provider settings that have no effect or cannot work. (#1267)
- The console page of a SAML provider shows its settings and the addresses to enter at the provider. (#1267)
- The report of `hearth migrate` counts the Keycloak users whose username is not their address, and names the applications that must send a scope with `client_credentials`. (#1269)
- SCIM: `GET /Schemas/{id}` and `GET /ResourceTypes/{id}`. (#1269)
- `POST /admin/backup/restore` answers `errors_not_listed`: how many conflicts it counted and did not list. A restore lists at most 1,000 conflicts of one kind for each realm. (#1271)
- `hearth backup token` and `security.backup.tokens`: a token for scheduled backups that can only call `POST /admin/backup`, has no end date, and is revoked by removing its line and reloading, on every node. (#1268)
- `hearth app create --token-env` and `--ca-cert`. (#1268)
- `systemctl reload hearth` works with the shipped unit. (#1268)
- SDKs (TypeScript, Python, Go): the login call takes `organization`, `prompt` and `resource`. In Go, use `BeginLoginWith`. (#1257)
- TypeScript SDK: `createHearthAuth` has `restoreSession()` to continue a session after a reload, `onTokenChange()`, and a `scope`. Pass `onTokenChange` to `createHearth`, and the React hooks update by themselves. (#1257)
- SDKs (TypeScript, Python, Go): the admin client gives a user a role and takes it away: `listUserRoles`, `assignUserRole`, `unassignRole`. (#1259)
- SDKs (TypeScript, Python, Go): the admin client manages the members and invitations of an organization: `listMembers`, `addMember`, `updateMember`, `removeMember`, `listInvitations`, `createInvitation`, `revokeInvitation`. (#1259)
- SDKs (Python, Go): a role has a scope kind (`scope_kind`, `ScopeKind`), and the calls that create and change a role take it. (#1259)
- Examples for FastAPI, Django, Echo, Express and Fastify, and an API reference in the README of the Python SDK. (#1277)
- **Cluster metrics:** `hearth_cluster_has_leader`, `hearth_cluster_is_leader`, `hearth_cluster_term`, `hearth_cluster_last_log_index`, `hearth_cluster_applied_index`, `hearth_cluster_voters` and `hearth_cluster_silent_voters`. See [what to alert on](docs/guides/clustering.md#cluster-status).
- **`Idempotency-Key`** for `POST` and `PATCH` in the admin API and SCIM: after a lost answer, send the same request again with the same key, and the change is made at most once. The bulk import, a move of users to another realm, the restore of a backup and `/admin/cluster/` refuse the header. A repeat answers `409` with `HEARTH_REQUEST_REPEATED`. See [Repeat a request safely](docs/guides/clustering.md#repeat-a-request-safely).

### Changed

- **Breaking:** a cluster cannot be upgraded from 6.x one node at a time. Stop all nodes, then start them all on this version: [the steps](docs/guides/upgrading.md#upgrading-a-cluster-from-v6-to-v7). A server with one node is not affected.
- **Go SDK, breaking:** the module path is `github.com/hearth-auth/hearth/sdks/go/v7`. Change `/v6` to `/v7` in `go.mod` and in every import.
- **Breaking:** the sign-in page shows only what `allowed_auth_methods` allows. A realm without `password` shows no password form and no "Forgot password?", and its forgot-password pages answer `403` with an explanation. A realm without `passkey` shows no passkey button. (#1275)
- **Breaking:** a password change that Hearth demands (the `UPDATE_PASSWORD` action or `password_policy.max_age_days`) refuses the current password, also without `history_depth`. The page of a password-reset mail refuses it too. (#1275)
- **Breaking:** the server does not start when `email.templates_dir` is not a directory, or when a mail template in it has a syntax error, an unknown variable, or only one of its two files (`.html` and `.txt`). The error names the file and the reason. Other files in the directory are left alone. Before, Hearth sent its own text and said nothing. Run `hearth config validate` before you upgrade. (#1275)
- **Breaking:** an app that sends `prompt=login` or `max_age` can no longer be signed in to through GitHub, or through an OIDC provider that sends no `auth_time`. These cannot confirm a new sign-in. A Google user is refused too while the last sign-in at Google is older than the app allows, because Google only shows its account chooser. The user is told to sign in another way. (#1275)
- **Breaking:** `auth_time` in the ID token of a provider sign-in is the time of the sign-in at the provider, not the time of the return to Hearth. If the provider does not say it, the ID token has no `auth_time`. (#1275)
- **Breaking:** the made-up address of an account whose provider sent none (`<uuid>@fed.<id>.local`) is no longer in the `email` claim of ID tokens, access tokens and `/userinfo`, and `email_verified` is left out with it. Apps identify such a user by `sub`. (#1275)
- **Breaking:** the audit export and the user export of the admin console count to `security.backup.export_rate_limit` together with the exports of the admin API (10 per user and hour by default) and answer `429` above it. They need the permission `hearth.export` next to `hearth.admin`; the role `realm.admin`, the only role with `hearth.admin`, holds both. A link on another website cannot start an export. The `realm_export_watermarked` event of a console export names the realm in `metadata.realm_slug`. (#1275)
- **Breaking:** `GET /admin/users/{id}/effective-permissions?scope=...` and the console's Permission Check follow the rule of the token endpoint: they show what a token for these scopes carries when a first-party application asks for it. An added `openid` no longer cancels the narrowing. A scope that does not exist, or a request of which no scope can be granted, gets `400` with `invalid_scope`, not an empty list. An empty `scope=` narrows nothing. (#1275)
- **Breaking:** an attribute definition of `type: enum` without `enum_values` is refused by `hearth config validate`, at start and at reload. It accepted every value. List the allowed values, or use `type: string`. (#1275)
- **Breaking:** `GET /admin/users/export` refuses a `format` other than `json` or `ndjson` with `400`. `format=csv` answered JSON. (#1275)
- **Breaking:** `POST /admin/realms/{id}/rotate-signing-key` needs `hearth.admin`. `hearth.realm.admin` is no longer enough, because a rotation can sign out everyone in the realm, full administrators included. (#1275)
- **Breaking:** `POST /webauthn/register/begin` answers `403 step_up_required`, also with the right password, when it would register the first second factor of an account, the person signed in with only a password, and the server delivers mail. The person enters a code sent to the address of the account at `/ui/account/mailed-code`; then the same call with the same token works. (#1286)
- **Breaking:** a rule that requires a second factor (`mfa_required` of a realm, organization or application, `mfa_required_roles`, `webauthn_required`) holds at once for apps. If the user signed in without the required factor, the refresh, code, device-code and token-exchange requests get `invalid_grant`, and the user signs in again. An access token that is already issued works until it expires. (#767, #1272)
- **Breaking:** an app that redeems a magic link at `POST /token` (`grant_type=urn:hearth:grant-type:magic-link`) must send its `client_id`, and its secret if it has one. The tokens belong to that app: its `scope`, its `mfa_required` and its DPoP proof count. Third-party apps get `unauthorized_client`. The SDKs send the secret now. (#1272)
- **Breaking:** the answer to a magic link holds a refresh token only if the app may use the `refresh_token` grant. A link that does not work any more and a missing second factor answer `400` with `error=invalid_grant`; they answered `401` and `403` with free text. The `error_code` is the same as before. (#1272)
- **Breaking:** a token exchange also follows `mfa_required` of the app that gets the new token, and `POST /authorize` with a bearer token also follows `webauthn_required`. (#1272)
- **Breaking:** the access-token lifetime of a realm (`auth.token.access_token_ttl`) also counts for machine tokens (`client_credentials`, `jwt-bearer`). They used the server-wide lifetime before. (#1272)
- **Breaking:** a `scope` that names a permission the realm does not know is refused with `invalid_scope`, also when a device asks for a code. It was left out of the token without a word. The realm knows a permission when it is registered, when a role grants it, or when a user holds it directly. (#1272)
- **Breaking:** a token exchange without `subject_token_type` is refused with `400 invalid_request`, as RFC 8693 says. (#1272)
- **Breaking:** the `jwt-bearer` grant refuses a public client that sends a secret with `401 invalid_client`, like the other grants. (#1272)
- **Breaking:** the admin API refuses `require_consent: false` for a third-party app with `400`, as `hearth.yaml` does. Such an app always shows the consent page. If the app is your own, set `trust_level` to `first_party`. (#1272)
- **Breaking:** a front-channel or back-channel logout address must name a host, without a user name or a backslash. A stored address that breaks this rule gets no sign-out message until you correct it. `http://[::1]` with a port is accepted for front-channel logout now. (#1272)
- **Breaking:** a role is assigned only where its `scope_kind` allows: a `realm` role for the whole realm, an `organization` role with an organization, `any` for both. Other requests get `400`, for users and groups, in the REST API, the console, imports of users and `hearth.yaml`. Assignments that exist already keep working, so look through them once: `GET /admin/roles/{id}/members`. A role made over HTTP is a `realm` role unless `scope_kind` says otherwise. (#1258)
- **Breaking:** a built-in role such as `realm.admin` or `org.owner` cannot be deleted or renamed, and keeps its scope and the permissions and parents that it was made with. Such a request gets `409` with `built_in_role`. Adding permissions works as before. (#1258)
- **Breaking:** the audit log refuses a filter that it cannot read, such as an action that does not exist or a date in another form, with `400`. It left the filter out and answered with every event. `GET /admin/audit` also refuses a parameter that it does not know. (#1258)
- **Breaking:** custom attributes of `type: number` accept only a number (`3`, `-1.5`, not `1,000`), and `type: boolean` only `true` or `false`, at every create and update, for users and organizations. Values already stored stay readable; correct one that does not fit before you change the attributes of that record. (#1258)
- **Breaking:** `hearth config validate` and the start refuse a seed user without a required attribute, with a value that does not fit, or with a role that may only be assigned in an organization. Hearth never made such a user and only logged it. (#1258)
- **Breaking:** once a realm has a trust policy, a server operator cannot change the policies of that realm, open its console pages without a policy that permits it, or restore an archive into it while the server runs. Use an administrator of the realm or a token from `hearth admin token`. The refusal is `403` with `realm_limits_operators`. (#1276)
- **Breaking:** creating and deleting trust policies needs `hearth.realm.admin`, and `source_realm_id` must be the system realm. A policy between two tenant realms never had an effect. (#1276)
- **Breaking:** `agents` is a reserved realm name. Rename a realm with that name before the upgrade. (#1276)
- **Breaking:** pages and routes of an agent capability that is off answer `404`. (#1276)
- **Breaking:** an app may ask one user for approval 100 times in 24 hours, then it gets `429`. (#1276)
- **Breaking:** a service that is not an agent cannot ask for approval with an exchanged token, and a token exchange refuses a subject token without `jti`. (#1276)
- **Breaking:** the claims of an agent access token are limited to 16 KiB, and `txn_id` to 256 bytes. (#1276)
- **Breaking:** an unknown `status` in the list of approval requests answers `422`. It answered with a list. (#1276)
- **Breaking:** SCIM `/Schemas` and `/ResourceTypes` answer a ListResponse (RFC 7644), not a bare array. (#1269)
- **Breaking:** `hearth config example -o` no longer replaces a file that exists. (#1268)
- **Breaking:** the start and `hearth config validate` refuse `security.captcha` without a Turnstile site key or secret, and an `auth` block that the default realm of a file without `realms` cannot meet. `hearth config validate` and `reload` also refuse certificate files that would stop the start. (#1268)
- **Breaking:** `hearth config reload` fails, and names the application, when the file removes the application's last credential. (#1268)
- **Python and Go SDK, breaking:** introspection mode without a client ID and a client secret fails when you construct the middleware. An app with this mistake answered `403` to every request; it now does not start. (#1277)
- **Breaking:** a third-party application always asks the user for consent, also when it was imported from Keycloak with `"consentRequired": false`. This includes applications that an earlier release imported: their users see the consent page at the next sign-in, and until then a refresh is refused with `invalid_grant` (`consent_required`) and the application can use no tool in their name. For your own applications set `trust_level` to `first_party`. The import report names the applications that had no consent page in Keycloak.
- **Breaking:** `security.password.kdf.max_in_flight` and `admin_max_in_flight` above 1024 are refused at startup. (#1279)
- **Breaking:** start and `hearth config validate` also refuse an application under `oauth_clients` that requires a second factor which `mfa_methods` does not offer. (#1282)
- **Breaking:** `hearth rbac orphans` refuses a directory that holds no store. (#1268)
- **Breaking:** when `sub` of an OIDC provider is mapped to a claim that only userinfo has, that claim is now the identity. Hearth used the plain `sub` until now, so people get a new identity at their next sign-in. (#1267)
- **Breaking:** on a server whose `oidc.issuer` or `token.issuer` ends with a slash, tokens that were issued with the doubled slash stop working at the upgrade. Its users sign in again. (#1268)
- **Breaking:** SDKs: the generated admin clients have the new routes and bodies. In Go, generated methods that gained a body or query parameters have a new signature: backup create and restore, leadership transfer, group roles, permission grants, webhook list and webhook deliveries. The Go types `ProtobufAny`, `V1Empty`, `V1RevokeConsentResponse`, `AdminBulkUsersJSONBody`, `AdminCreateWebhookJSONBody` and `AdminUpdateWebhookJSONBody` are gone, and so are the matching models in Python. The last three have a struct in their place: `AdminBulkUsersRequest`, `AdminCreateWebhookRequest` and `AdminUpdateWebhookRequest`. The handwritten clients did not change. (#1276)
- A password change refuses the current password as the new one, whatever `password_policy.history_depth` says. The change that a required action asks for did so already.
- A password change writes one `credential_changed` event with the user as the actor. It wrote two of them and a `credential_set`, most without an actor.
- `POST /admin/users/{id}/password-email` no longer answers `409` in a realm that allows `magic_link` or `passkey` but not `password`. It sends the welcome email with a link that signs in once. (#1275)
- A person without administrator rights gets the account page after the sign-in, not the page "Hearth admin console". `/ui` leads there. (#1275)
- `/ui/account/consents` is now a redirect to `/ui/account/applications`. The two pages showed the same list. (#1275)
- The account page offers a passkey or an authenticator app only where the realm allows that method. A passkey that the realm no longer allows can still be deleted there. (#1275)
- The entry in an authenticator app carries the `product_name` of the realm instead of "Hearth". Entries that exist keep their name. (#1275)
- `/ui/account/sessions` names the app of each app sign-in and shows it below the browser that it was opened from. It showed "Unknown device". (#1275)
- In a realm whose `allowed_auth_methods` has no `password`, the registration page asks for no password, and no password is stored. The person proves the address, and then signs in with a mail link or sets up a passkey. (#1275)
- A realm with a required user attribute without `ask_user` no longer shows "Create account", nor does a realm that allows only outside providers. The form could never lead to a sign-in. (#1275)
- The registration limit counts the last hour. Before, a steady trickle of registrations below the limit was refused after the tenth, until one hour without any. (#1275)
- Text on buttons is dark or white, whichever has the higher contrast with `web.primary_color`. (#1275)
- Pages of a signed-in person show the colors of the realm that the person is signed in to. (#1275)
- The Claim Profile page of a realm lists the built-in claim mappings, marked as built-in, beside those of `hearth.yaml`. (#1275)
- The registration page answers `429`, not `400`, when an address registers too often. (#1286)
- The cookie `hearth_ra_session` lives for a day instead of 15 minutes. The step that it belongs to still ends after 15 minutes. (#1286)
- A sign-in, password change, password reset or registration gives back its hashing permit when the hash ends, not when the answer is ready. `hearth_kdf_compute_seconds` now measures the hash only. (#1279)
- Every request that hashes a password or recovery codes now asks for a permit and can answer `503` with `Retry-After` while hashing is overloaded. New cases: setting up an authenticator app, new recovery codes, and passwords set by an administrator. A shed uses up no mailed link and no recovery code, and does not count as a wrong password. (#1279)
- Every hash for an account of the system realm uses the reserved admin permits. (#1279)
- `security.request_shaper` counts an exact sliding second. A client could send up to twice its limit around the edge of a window before. (#1279)
- Import errors about a password hash now read `invalid input: password_hash: ...` (before: `password_hash: invalid input: ...`). (#1279)
- An app that asks for a grant it may not use gets `error=unauthorized_client`. It got `unsupported_grant_type`, which is now only for a grant that Hearth does not know. `error_code` is still `HEARTH_UNSUPPORTED_GRANT_TYPE`. (#1272)
- A broken or empty body and an unregistered redirect address at the OAuth endpoints answer `400` with `error=invalid_request` and an `error_code`. (#1272)
- A token from a token exchange lasts at most the realm's `access_token_ttl`, not the server-wide one. (#1272)
- Opening the same sign-in link twice gives the app a new code. Hearth passes `nonce` through and no longer refuses one that it saw before; the app compares it. (#1272)
- `prompt=select_account` shows the sign-in page to a signed-in user, and `prompt=consent` shows the consent page also for a first-party app. A token stays limited to the permissions that the request named, whatever the user ticks. (#1272)
- A wrong or missing `response_type` goes back to the app with `unsupported_response_type` or `invalid_request`, and a refused authorization request names the reason in `error_description`. (#1272)
- Errors below `/admin/` are JSON, also for an unknown address or a body that cannot be read. `error_description` says what is wrong with a value, on every route that answers with `error_code`. (#1258)
- A narrowed agent access token keeps the `aud` of the token it was made from. (#1276)
- The approval pages show the name and the e-mail address of the user, not only the ID. (#1276)
- The audit log names the client that did a token exchange, and records refused tool calls too. (#1276)
- `openapi.json` describes every route that the server serves, and says for each whether it needs a bearer token. Three deletes (realm, agent, user consent) are described with their real answer, 204. (#1276)
- The server log and the audit log name the cause of a failed sign-in with a provider. An error of the provider other than a cancel now has the reason `provider_refused` (OIDC: before `denied`; SAML: before `status`). (#1267)
- The refusal of a webhook or provider address no longer says whether the host exists or which address it has. The server log does. (#1267)
- SCIM: a filter on an attribute that Hearth does not store answers `400 invalidFilter`, not an empty list. `externalId` in a filter on groups respects upper and lower case. (#1269)
- SCIM: audit events name the changed attributes, the group, and the provisioning token as `scim_token:<realm id>`. (#1269)
- `hearth migrate` into a new data directory leaves the setup page open and says where the setup token is. (#1269)
- The Keycloak and Auth0 imports keep the exact redirect addresses of an application and name each one that they leave out. Relative Keycloak addresses are joined with `rootUrl`. (#1269)
- The CSV user import writes only what changed. It stops before the request time limit and says at which row to go on. (#1269)
- The migration history shows one entry for each run and keeps the newest 20 for each pair of realms. (#1269)
- SCIM: a create in a realm that reached its quota answers `429` with `HEARTH_QUOTA_EXCEEDED`, not `403`. (#1282)
- `hearth backup restore --dry-run` compares the archive with the data that is there, and the command prints every kind of record. (#1271)
- `hearth backup restore` names the users whose password hash the server refuses to check. They need a new password. (#1271)
- When the check of the audit chain fails, the server log names the place. (#1271)
- `hearth admin token` without `--config` uses the issuer of the last server start, and refuses when there is none. (#1268)
- Hearth creates its data directory with mode 0700. An existing directory keeps its mode: run `chmod 700` on it. (#1268)
- The log has no colour codes unless it goes to a terminal. (#1268)
- SDKs (TypeScript, Python, Go): when Hearth refuses a token call with `required_actions_pending`, the call gives `RequiredActionError` with the names of the actions, in place of the general server error. (#1257)
- SDKs: an answer that is larger than the limit is an error. (#1257)
- TypeScript SDK: in introspection mode, the claims that a route gets hold the live roles, permissions and groups. In all three SDKs they hold no organization groups in that mode. (#1257)
- TypeScript SDK: the message of a failed request names the reason, and `cause` holds the original error. (#1257)
- Python SDK: `HearthError` is a `HearthSdkError`. A realm name with characters that Hearth does not allow raises `ConfigurationError`. (#1257)
- **Cluster mode is supported.** It was experimental. Read [the limits of a cluster](docs/guides/clustering.md#limits-of-a-cluster) first. A `cluster:` section no longer needs `experimental_opt_in: true`, and a file that still has the key starts as before. (#650)
- **Cluster:** a node syncs its disk once for all changes that it applies together, not once per change. Many writes at the same time are faster.
- **Cluster:** a leader that is stopped hands over to another node first. Before, the cluster had no leader for 4.5 to 6 s after each stop of a leader.
- **Cluster:** the line `state machine apply complete` is logged at `debug`. It was one `info` line per write on every node.
- **Breaking:** a sign-in through an outside provider is refused when it lacks the user ID that you match people by: the claim that `claim_mappings` names for `sub`, or the attribute that `attribute_map` names for `external_sub`. Before, Hearth used the provider's own user ID instead, which can be the ID of another person. If your mapping never worked, for example because of a typing error, nobody can sign in through that provider after the upgrade. Before you upgrade, let the provider send the claim for every user, correct its name, or remove the mapping. See [Providers that match people by another user ID](docs/guides/upgrading.md#providers-that-match-people-by-another-user-id). (#1291)
- **Breaking:** every entry of `claim_mappings` reads the claims as the provider sent them. Before, an entry could read what another entry had just written: with `email: upn` and `sub: email`, people were known by their `upn`, not by the provider's `email`. If you map both `email` and `sub: email`, change `sub` before you upgrade to keep the present links. See [Providers that match people by another user ID](docs/guides/upgrading.md#providers-that-match-people-by-another-user-id).
- A SAML response or metadata file with bytes that are not UTF-8, or with a character that XML does not allow (`&#xFFFE;`, `&#xFFFF;`), is refused. So is one with an attribute that cannot be read, such as `Destination="&foo;"`: before, Hearth treated the attribute as missing.
- A back-channel logout notice that did not arrive is sent again, at most three times within 42 seconds. An app can receive the same logout token more than once. (#1291)
- The log of the storage engine is shortened at 3/4 of `storage.wal_max_size_bytes`, while writes go on. Before, the server stopped all writes when the log was full, for up to 13 disk syncs.
- The default of `storage.max_writes_in_flight` is 128. It was 32, which one short pause of a healthy disk could fill. A stalled disk can hold up to 128 waiting writes, about 20 MB more memory. A value in your `hearth.yaml` stays as it is.
- The threads that a stalled disk added for sign-ins and other requests end after 10 seconds without work, also under a steady load. They stayed until the load ended.

### Fixed

- Fewer writes are refused with `503` and `HEARTH_CLUSTER_UNAVAILABLE` on a server that is not overloaded. The pauses of the storage engine filled `storage.max_writes_in_flight`, and more CPUs did not help. (#910, #937)
- Token introspection does not stall every minute after many users were imported. A background job read one deleted row per imported user again each time. (#911)
- The passkey button of the sign-in page works while the browser's passkey autofill waits in the background. (#1275)
- A realm or server that has reached its session limit says so after the right password, with status `429`. It said that the credentials were wrong. (#1275)
- A used or expired password link says so at once, before the person types a new password. (#1275)
- An expired second step, a cancelled set-up and "sign out this device" lead back to the sign-in page of the same realm. (#1275)
- The verification link of the `VERIFY_EMAIL` action works in another browser and on another device. It answered "No active required-action session". Links that were mailed before this version still need the browser of the sign-in. (#1275)
- Starting a passkey registration on the account pages, where the realm does not allow passkeys, answers `403` with `HEARTH_MFA_METHOD_NOT_ALLOWED`. It answered `500`. (#1275)
- Recovery codes work in lower case and with spaces or dashes. (#1275)
- An e-mail code that has expired or was used up says so and points to "Send a new code". (#1275)
- The account page no longer says "MFA is not enabled." to a person with a passkey. (#1275)
- When a sign-out could not be stored, the page says so and the browser keeps its session, so that the person can try again. It showed the sign-in page while the session went on. (#1275)
- When an authenticator app was removed and only the audit entry could not be written, the account page no longer says that the app was kept. (#1275)
- Long email addresses wrap on the account pages of a phone. (#1275)
- A logo from another host (`branding.logo_url`, `client_logo_url`) is shown. The page policy admits exactly the origin of the logo. (#1275)
- `seed_users[].email_verified: false` leaves the account waiting for the address check, as the reference says. An account that already exists keeps its state. (#1275)
- Mails and pages for a password reset or a magic link name the lifetime that you configured. (#1275)
- A verification mail that could not be sent no longer counts against the hourly limit of the address. The next sign-in sends a new one. (#1275)
- A person who was deleted and is invited again can accept the invitation at once, not only after 90 days. (#1275)
- A signed-in person can accept an invitation when the server admits no new accounts. (#1275)
- A first sign-in with a mail link says that the realm needs an attribute that no page asks for, not that the link has expired. (#1275)
- When the password pepper is missing or has another version, the log has one error that names `security.password.pepper`, and the sign-in attempts lock no account. (#1275)
- The "server is busy" page of the address check with a password has a link back to its form. (#1275)
- A SAML sign-in that fails returns the browser to the realm's login page, which says what happened, instead of a page of JSON. A caller that does not accept `text/html` still gets the JSON error. (#1275)
- After a failed sign-in at a provider, the login page still knows the app that the user came from. (#1275)
- A mistyped password on the "link your account" page can be corrected there. Before, the user had to start again at the provider. The usual limit for wrong passwords applies. (#1275)
- The account page of a user whose provider sent no email address offers to add one. It no longer shows the made-up address, nor offers to mail a password link to it. (#1275)
- The Abuse Monitor counts every event of the last 24 hours, up to 100,000 of each kind (above that it says "more than 100000"). It stopped at the first 200 of each kind, so the counters, the addresses and the recent events showed the start of an attack and not its present state. If the audit log cannot be read, the page says so. (#1275)
- The Claim Profile page shows the settings in use. After `hearth config reload` it kept those of the last start. (#1275)
- The Migrations page gives commands that run as shown, with `--url` and `--token-env`, and refuses a destination realm that does not exist, is not active, or is the source itself. (#1275)
- The test email of the set-up wizard is a test email. It said "Hearth setup required" and had a dead link. With `transport: log` the wizard and the settings page say that nothing was delivered and where to look. (#1275)
- The first start with your own `storage.data_dir` no longer logs that the directory changed between startups, nor that other settings changed. (#1275)
- The webhook form of the console says that only `https://` addresses work, and the Migrations page no longer says that moves run at startup. (#1275)
- The last page of the set-up wizard no longer says that an invitation was sent when the mail server refused it. (#1275)
- With `server.trust_forwarded_proto`, a request with a list in `X-Forwarded-Proto` that starts with `https` (several proxies in a row) gets cookies with `Secure`, as it already got HSTS. (#1275)
- The export links of the audit page encode their filter values. A filter with `+` or `&` exported other events than the page showed. They also follow filters that were changed after the page was opened. (#1275)
- A sign-in through an OIDC or SAML provider in a realm that reached `quotas.max_sessions` shows the page about the limit, with `429`. It said that the sign-in did not finish. (#1286)
- A page of a required action whose time is over leads back to the sign-in page of its realm. It led to a page that does not exist. (#1286)
- The audit log holds a `login_failed` event with the reason `account_unverified` when somebody gives the right password of an account whose address is not verified. (#1286)
- A SAML response whose status only ends in `status:Success` is refused. (#1286)
- A page on an origin in an app's `cors_origins` can read `/userinfo` and `/v1/me/permissions`. (#1272)
- A refused token gets a `WWW-Authenticate` header at `/userinfo`, `/v1/me/permissions` and `/oauth/consents`, and a wrong client secret at every grant of `/token`. (#1272)
- `/userinfo` shows no permission that the token was not given. (#1272)
- A native app can redeem a code that it got at a loopback address with a port of its choice. (#1272)
- A pushed signed request that names another DPoP key than its sender answers `400 invalid_dpop_proof`. (#1272)
- Discovery names `registration_endpoint` only where the realm accepts registrations, also at the root address of a server with one realm or a default realm, and the protected-resource document lists only scopes that the realm knows. (#1272)
- `POST /admin/applications` takes `access_token_authorization` in lower case too. (#1272)
- A device poll that is refused because the client lost the device grant keeps the approved code, and a device grant that fails leaves no session behind. (#1272)
- A sign-out without `id_token_hint` says that the hint is missing. (#1272)
- After a storage error during a planned key change, a server reads the previous signing keys again. It refused their tokens until the next key change. (#1272)
- Error pages for a bad request are no longer titled "Not Found". (#1272)
- The front-channel logout page without an address to go to says that the user is signed out. (#1272)
- Signing out in the Hearth pages shows an error when the session could not be ended. (#1272)
- Saving a built-in role in the console works, and a refused change says why. It gave an error page. (#1258)
- Audit filters and webhook event filters take both spellings of an action, `UserCreated` and `user_created`, so a webhook can be written back as it was read. The actor filter takes an e-mail address too, and names the user IDs when two accounts have it. (#1258)
- `POST /admin/users/{id}/roles` and `POST /admin/groups/{id}/members` answer `404` for a user or a group that does not exist. (#1258)
- The guided setup keeps its realm on every step, ends with links that work, and invites a colleague with the mail that sets a first password. (#1258)
- The page of an application shows the addresses of its realm. (#1258)
- The console makes an application without a redirect address, for `client_credentials`, and refuses a slug that another application of the realm has. (#1258)
- The webhook list shows the last delivery. (#1258)
- Permission Check shows its two buttons. (#1258)
- The console marks roles that are no longer in `hearth.yaml` and does not offer them, names the member limit or an open invitation as the reason of a refusal, warns that a user made under Admin Users is an administrator of the whole server, and warns that the visual config editor drops comments. (#1258)
- The guides, the README and the example configurations match the server: routes, headers, configuration keys, defaults and answers. (#1276)
- `userinfo_endpoint` of an OIDC provider is now used for details that the ID token leaves out. If the endpoint fails and the address, or the claim mapped to `email` or `sub`, is still missing, the sign-in is refused. A `userinfo_endpoint` at a private address was not called until now and needs `security.login_providers`. (#1267)
- `email_verified` sent as text (`"true"`) is understood. (#1267)
- A SAML user without a mapped display name gets the first and the last name as display name. (#1267)
- A server fault during a SAML sign-in is no longer recorded as a refused answer. (#1267)
- SCIM: a PATCH that also changes an attribute that Hearth does not store, for example a job title, no longer fails as a whole. (#1269)
- SCIM: a filter on the members of a group finds the group. (#1269)
- SCIM: a user without an attribute that the realm requires gets `400`, not `500`. (#1269)
- SCIM: refusals for unknown addresses, methods and page values have the SCIM error form; `401` and `429` have their headers. (#1269)
- `onboarding.enabled: false` closes the setup page also when a setup token file exists. (#1269)
- Service accounts no longer make a Keycloak import fail. The report gives the position in the file and the Keycloak ID of each user that failed. (#1269)
- A CSV row without a name is imported with the address as the name. (#1269)
- An unknown realm in the address of an endpoint answers with an `error_code`. (#1282)
- Signing out in a browser shows the signed-out page also when an app could not be told. (#1282)
- SCIM: a refused DPoP proof has the SCIM error form and `WWW-Authenticate`. (#1282)
- A restore into a large realm needs no more memory than one into an empty realm. (#874, #1271)
- A restore that only adds or skips keeps the SAML key of the realm. A restore that did not finish still brings back the key of the archive when it is continued. (#1271)
- A restored realm keeps its creation time. (#1271)
- `hearth backup restore` goes on merging SST files after one merge failed. (#1271)
- Waiting approval requests no longer vanish from the list after the clock of the server was far ahead. (#1271)
- In a cluster, a node checks its clock before it becomes the leader. (#1271)
- On a single server, repeating a revoke or a removal answers success only after the first one is on the disk. (#1271)
- A slash at the end of `oidc.issuer` or `token.issuer` broke the discovery of each realm. (#1268)
- `hearth app create` and `hearth config example` ended without a word when they failed. (#1268)
- The systemd unit hid the size of the memory, so the in-memory cache had its smallest size. Copy the new unit file. (#1268)
- The error for a damaged SST file names the file. (#1268)
- Go SDK: `ClientCredentials`, `StartDeviceFlow` and `BeginLogin` request every scope they get, not only the first. (#1257)
- Python SDK: `jwks()` works for a realm that also has an RSA key. `exchange_code` and `refresh_tokens` send the configured client secret. The package has type information. (#1257)
- TypeScript SDK: `createOrganization` does not need `mfa_required`; `request.hearthClaims` has a type in Fastify. (#1257)
- Examples: the SAML example runs, and the full-stack demo leaves other programs alone and works on other ports. (#1257)
- The webhook routes of the admin API answer `503` with `Retry-After` and `HEARTH_CLUSTER_UNAVAILABLE`, `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN` or `HEARTH_DISK_FULL` when the server cannot store a change for the moment. They answered `500`.
- When a change was made but its audit event has to wait, the answer is `503` with `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`. It could be `HEARTH_CLUSTER_UNAVAILABLE` or `HEARTH_DISK_FULL`, which say that nothing was written.
- **Cluster:** a write of up to 4 MiB reaches a follower over a slow link. It was sent again and again without end, and nothing after it was copied.
- **Cluster:** a leader waits before it tries an unreachable node again, also with a snapshot. It tried about 260 times per second, which used most of a processor core and filled the log.
- **Cluster:** the failed sign-ins that a node counts stay its own when it gets a snapshot. The counts of another node replaced them.
- **Cluster:** a node forgets the keys and settings of a realm that another node deleted. They stayed in its memory until a restart. (#758)
- **Cluster:** a step-down with `POST /admin/cluster/transfer-leadership` no longer stops the whole cluster. Reads go on, and writes, sign-ins included, wait less than a second for the new leader. All nodes answered `503` for about 4 s.
- **Cluster:** the end of a session, a suspended realm, a shorter session limit or a blocked DPoP key reaches every node within about 2 s, also when the node that made the change stops or cannot reach the leader right after it. The other nodes could go on without it until the next such change or the next leader.
- **Cluster:** a SCIM client that reads the user list page by page gets every user, also when different nodes answer the pages. Users could be missing when others had been added since an earlier read.
- **Cluster:** a node that comes back after it was cut off or frozen no longer interrupts the healthy nodes for 1 to 2.5 s.
- **Cluster:** a write on a follower that waits while the leader is elected again goes through when the same node wins. It hung for 12 s and failed.
- **Cluster:** each webhook delivery is sent by one node. After a restart, every node sent the deliveries that were waiting, so a receiver got them several times.
- **Webhooks:** an event that is recorded while the cluster cannot take writes, or whose webhooks cannot be read at that moment, is delivered when the cluster answers again within five minutes. It was lost.
- **Webhooks:** the test message of the admin console carries `X-Hearth-Signature` and `X-Hearth-Timestamp` like every delivery, and the guide explains how to [refuse old messages](docs/guides/webhooks.mdx#refuse-old-messages) with them.
- `hearth config validate` reports a certificate, key or CA file of the `cluster` section that does not exist, and a node that cannot read one names the setting and the file.
- **Linux ARM64:** `hearth --version` names its own release. The program of a release gave the version of the release before. (#1245)
- A change whose audit event is lost is always logged at `error`, with the action and the target. Some were logged at `warn`, and one line had no target.
- An action that an administrator gives a user during the last required step comes before the session. (#1291)
- A SAML or Apple sign-in as another person ends the session that the browser held before, as every other sign-in does. (#1291)
- An authorization request of an app without the `authorization_code` grant returns to the app with `unauthorized_client`. A full disk or an unavailable cluster answers with a `503` page. (#1291)
- A backup request for a realm that the caller may not export spends none of the caller's export quota. (#1291)
- The pages for a locked account at a provider link and for an ended session lead back to the sign-in page of the realm. (#1291)
- TypeScript SDK: `requirePermission()` refuses introspection without client credentials when it is set up. (#1291)
- PHP SDK: empty client credentials count as missing. (#1291)

### Removed

- `resource_indicators_supported` in the discovery document. No standard defines it, and it was always `true`. The `resource` parameter works as before. (#1272)

### Security

- The filter for an SVG logo in emails writes a double quote inside an attribute as `&quot;`. Before, the text after it could become an attribute that the filter had not checked.
- **Breaking:** the answers of `/admin/webhooks` no longer hold `secret`. Keep your own copy, or set a new one with `PUT /admin/webhooks/{id}`. The generated Python client of an earlier SDK expects the field: update the SDK together with the server. See [Webhook secrets](docs/guides/upgrading.md#webhook-secrets).
- A change to a user, group, role or organization by an administrator without `hearth.admin` is now refused also when an affected user becomes a stronger administrator while the request runs, in the admin API and in SCIM. `POST /admin/users/bulk` (`disable`) reports such a user as an error in that user's result. When admin rights change all the time during a request, the answer is `503` and nothing is changed. (#1290)
- The answer to a request for a sign-in link takes the same time whether or not the address has an account, on the page and in the API. (#1275)
- Magic links and password links that were mailed before the realm switched the method off no longer work. (#1275)
- A passkey ID that another user of the realm registered as a discoverable passkey is refused in every registration. A registration that did not report the passkey as discoverable could take it. (#1275)
- "Send again" on the page for the email address sends a mail only while the sign-in asks for that step. (#1275)
- CSV exports of the audit log and of the user list put `'` before a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return, so that a spreadsheet does not run it as a formula. The user list had this for the first four only. (#1275)
- At `log_level: trace`, a request body with a field of the wrong type is no longer written to the log or the trace export with its value. A password sent as a number could get there. (#1275)
- Somebody who signed in with only a password now enters a code sent to the address of the account before setting up its first authenticator app or passkey, at sign-in, for an application or a device, and on the account page. So a first password that other people know no longer gives them an account that an administrator made or imported, in a realm that requires MFA. The same code comes before a change of the email address on the account page; a person who cannot read the old mailbox any more needs an administrator to change the address. Hearth does not ask after a sign-in with a mailed link, a mailed code or a provider, for an account without a real address, or when the server delivers no mail (`email.transport: log`). When your mail transport is configured but does not work, repair it first: nobody can set up a first second factor after a password sign-in until then ([Troubleshooting](docs/guides/troubleshooting.md#the-first-second-factor-cannot-be-set-up)). (#1286)
- Another person's wrong passwords no longer keep a user out of the sign-in form in a browser they signed in from before. Wrong passwords from such a browser are audited as `login_failed` with `reason: wrong_password_known_device`. (#1279)
- The user import (`POST /admin/users/import`) and `hearth migrate` limit the work factor of a password hash: Argon2id 8 times the default memory and work (or the realm's own cost, when higher), bcrypt cost 13, scrypt `ln=17,r=8,p=1`, PBKDF2-SHA256 1,200,000 iterations (600,000 with a digest longer than 32 bytes). The API refuses such an entry; a migration imports the user without a password and names the user in the report, so send these users a password email. Stored hashes up to the sign-in ceilings keep working, and a restore keeps every hash. Sign-in now refuses PBKDF2 hashes with a salt or digest above 1024 bytes or more than 4,000,000 rounds. `hearth migrate --config` also reads the realm's Argon2id cost. (#1279)
- A token exchange with a DPoP-bound `actor_token` needs a proof with the same key. (#1272)
- A DPoP proof that carries a private key is refused. (#1272)
- A client assertion or JWT-bearer assertion is refused before its `nbf` time. (#1272)
- Invitations to an organization count against the limits for outgoing mail (`outbound_volume_shield`, `cross_realm_aggregation_cap`), in the console and over REST. Over the limit, no invitation is made and REST answers `429`. (#1258)
- An access that a user revokes on the delegations page stays revoked until the user signs in to the application again. (#1276)
- An approval ends when the user withdraws the consent it was given under, or when the application or agent is switched off. (#1276)
- Every start writes `hearth.wal` again under a new data key, without the records that are already in SST files. (#1271)
- Deleting a user deletes every invitation to the address, answered and expired ones too. (#1271)
- A realm that was suspended or archived while its restore or import was unfinished stays closed when that is finished. A suspended one needs `unsuspend`; an archived one comes back at the next start or reload with the realm in `hearth.yaml`. (#1271)
- A token revoked while the clock of the server is far ahead no longer makes the server forget other revocations after the clock is corrected. (#1271)
- Python SDK: JWT-shaped text in an error message is replaced with `[redacted]`. `repr()` of an answer leaves its tokens and secrets out. (#1257)
- TypeScript SDK: `HearthError` masks tokens in its message, `cause` leaves out the text that its message quotes, and a client secret in a web page gives a console warning. (#1257)
- TypeScript SDK: a session in the browser's storage belongs to one realm and one client. Another app on the same origin with the same storage prefix no longer sends or removes its tokens. (#1257)
- **Cluster:** a token or session that is revoked directly after its sign-in is revoked, whichever node takes the request.
- When a first-party app asks for a scope that the user does not hold, together with a standard scope such as `openid`, the browser sign-in issues a token without `permissions`, as the device flow does and the `custom-permissions` specification requires. The token carried the user's permissions. An app that needs all permissions of its user asks only for standard scopes. App sign-ins made before the upgrade keep their permissions when they are refreshed: to apply the rule to them, end those sessions (`DELETE /admin/sessions/{id}`, or sign out the user) (#1246).
- A CAPTCHA challenge of an address ends only with a solved CAPTCHA or after `challenge_ttl_secs`. (#1291)
- The in-memory counters of sign-in and registration attempts hold at most 100,000 entries each. (#1291)
- A request for a password link takes the same time whether or not the address has an account. (#1291)

## [6.0.0] — 2026-12-29

### Added

- **Post-quantum key exchange:** TLS 1.3 connections prefer X25519MLKEM768. A connection that is recorded today then stays secret when quantum computers can break the older key exchanges. This covers the HTTPS listener, the links between cluster nodes, and calls to other services. Clients without support connect as before. Tokens are signed as before.

### Changed

- **Breaking:** a cluster cannot be upgraded one node at a time. Stop all nodes, then start them all on this version: [the steps](docs/guides/upgrading.md#upgrading-a-cluster-from-v5-to-v6). A server with one node is not affected. (#1226)
- Hearth uses `aws-lc-rs` in place of `ring` for all its cryptography. Keys, tokens, stored data and backups keep their format.
- Newer versions of the libraries that Hearth is built with, among them tokio 1.54.1, hyper 1.13.1, h2 0.4.21, ureq 3.6.1 and zstd 1.6.0.
- **TypeScript SDK, breaking:** needs Node.js 22 or later on the server. Node.js 20 gets no security fixes since April 2026.
- **Go SDK, breaking:** the module path is `github.com/hearth-auth/hearth/sdks/go/v6`. Change `/v5` to `/v6` in `go.mod` and in every import. (#1242)

### Fixed

- **Cluster:** a change that was made keeps its audit event when the leader goes away in between. The node keeps the event on its disk and writes it once when a leader answers again, also after a restart. A late event holds the time of the change in `metadata.changed_at_micros`, and webhooks get it when it is written.
- **Cluster:** a write that waits while the leader stops answers `503` with `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`. It answered `500`.
- A change with several audit events, such as a new password that ends sessions or the removal of several members, is done in full and records all of them when one cannot be written.
- A code or a session that is refused gets its own answer, such as `invalid_grant`, also when the audit event of the ended session cannot be written. It got a storage error.
- A restore with `overwrite` puts an account back when the audit event of its removal cannot be written, and a connector that cannot be switched off no longer keeps the others on.
- `token_issued`, `required_action_completed`, `required_action_auto_cleared` and the events of bulk operations are recorded only when the change was made. `audit_log_pruned` is recorded after the prune, with `deleted` and `complete`.

## [5.0.0] — 2026-12-26

Version 5.0.0 changes many defaults and refuses more mistakes. Before you upgrade:

1. Read the entries marked **Breaking**, and [the upgrade guide](docs/guides/upgrading.md).
2. Run `hearth config validate` of the new version on your `hearth.yaml`, and correct what it names.
3. Stop Hearth, in a cluster all nodes, and copy the whole data directory. The first start converts it, and the
   copy is the only way back to an earlier version.
4. Behind a proxy, set `server.trusted_proxies`. Without it all public apps share one request limit.
5. Upgrade the server before the SDKs. After the upgrade every user and every app signs in once more, and tokens
   for scripts and metrics must be made again.

### Added

- **SAML sign-in from the company portal**: with `portal_sign_in: true` on a SAML provider, a tile in Okta or Google Workspace starts a normal sign-in at that provider. Off by default. (#1162)
- `login_failed` is recorded for refused passkeys, sign-in links, e-mail codes and network policies, with the method and the client's address. `session_created` names the method and the second factor. A server records at most 600 failed sign-ins of a realm in 10 minutes; `metadata.not_recorded` holds the number of the others. (#1164)
- Realm settings that had no key in `hearth.yaml` have one: `auth.default_required_actions`, `email.templates`, `auth.email_code` (`ttl`, `max_attempts`), `auth.mfa_required_roles`, `auth.password_policy.breach_check`, `web.logo_file`, `web.primary_color` and `audit.retention_days`. (#1166)
- The check of the console's config editor names the realms that the edited file does not declare and that Hearth would archive. (#1166)
- **Python SDK:** handlers read the checked claims from `request.hearth_claims` (Django), `scope["state"]["hearth_claims"]` (ASGI) or `environ["hearth.claims"]` (WSGI). (#1170)
- Hearth loads a renewed TLS certificate within a minute, without a signal or a restart. (#1172)
- `dpop_jkt` at the authorization and pushed-authorization endpoints, and `cnf` in introspection answers (RFC 9449). (#1173)
- Token answers state the granted `scope`, and a refresh can ask for less scope. (#1173)
- `[::1]` and private-use addresses such as `com.example.app:/path` can be registered as redirect addresses. (#1173)
- RFC 8414 and RFC 9728 documents for each realm. (#1173)
- Client ID Metadata Documents: a realm with `auth.dcr.client_id_metadata_documents: true` accepts the `https` address of a client's metadata document as `client_id`. Off by default. (#1173)
- A browser app can register itself with `POST /register` and read the token answers. (#1173)
- Applications in `hearth.yaml` take `backchannel_logout_uri`, `frontchannel_logout_uri`, `mfa_required` and `cors_origins`. (#1175)
- Audit action `sign_in_notice_failed`: a mail about a changed sign-in method could not be sent. (#1181)
- The user gets a mail when a passkey or TOTP is added, the password is changed on the account page, or an outside sign-in is unlinked. (#1181)
- Changes of roles and webhooks, requested password e-mails and requested configuration reloads are recorded in the audit log: `role_created`, `role_updated`, `role_deleted`, `webhook_created`, `webhook_updated`, `webhook_deleted`, `password_email_requested` and `config_updated`. A webhook without an event filter gets them too. (#1180)
- **`hearth backup restore --accept-broken-audit-chain`** restores an audit log whose hash chain is broken in the archive, prints each break and records them in the audit log of the realm. Without the flag the restore refuses such an archive before it writes anything. `backup create --include-audit` and `backup verify` report a broken chain and its places. (#1185)
- **The answer and the report of a restore list** the records that were not restored, and the users and rights that a restore into a live realm brings back (`records_not_restored`, `counts`, `returned`). (#1185)
- The console's edit page can set a password for a user who has no way to sign in. (#1190)
- The admin API's answer names removed sign-in methods in the header `Hearth-Removed-Sign-In-Methods`. (#1190)
- The user gets a mail when a passkey or an authenticator app is removed from the account, and after a required password change. (#1191)
- On the account page a recovery code removes a lost authenticator app or makes new recovery codes. (#1191)
- The buttons of outside providers appear on the registration page of a realm with open registration. (#1196)
- An account without a password can confirm a new provider with any other sign-in to it. (#1196)
- The consent page, the device page and the lists of a user's applications show the `display_name` and `description` of each scope bundle of `hearth.yaml`. The consent page and the device page also name the protected resource. These texts are now visible to users: read them once. (#1206)
- `hearth admin create --user <email>` creates an administrator of the server on the host, while the server is stopped, and prints a link that sets the password once. See "No administrator can sign in" in the disaster recovery guide. (#1208)
- Every answer of the admin API with a user holds the user's `attributes`, left out when there are none. (#1208)
- The six `/webauthn/*` routes are also served under `/realms/{realm_name}`. (#1208)
- `POST /admin/realms/{id}/replace-saml-key` replaces the key that signs a realm's SAML requests: `step=publish` and `step=switch` with both certificates in the SP metadata in between, or `step=now` for a stolen key. (#1208)
- Hearth logs a warning from 30 days before the certificate of a SAML provider expires. (#1208)
- An agent signs in at the token endpoint with a login of its own (`client_credentials`, or as the actor of a token exchange). `POST /v1/agents` takes `scopes` and `jwks` and returns the login once. New routes: `GET` and `PATCH /v1/agents/{id}/login`, `POST /v1/agents/{id}/login/secret`. (#1209)
- `PATCH /v1/agents/{id}` takes `owner_type` and `owner_id` and gives an agent a new owner. The agent answers carry `not_served_reason`. (#1209)
- The access token of a third-party app carries the tool permissions (`tool.*`, `toolgroup.*`) of the scopes that the user agreed to and holds. Roles, groups and other permissions stay out. (#1209)
- `token_exchange_clients` on an application (in `hearth.yaml`, the admin API and the console) and on the login of an agent lists the clients that may exchange its tokens. (#1209)
- A user approves or denies the tool calls of an agent at `/ui/account/approvals` or with `POST /v1/approval-requests/{id}/approve` and `/deny`. (#1209)
- `hearth realm delete <name>` deletes an archived realm for good, and `hearth realm rotate-signing-key <name> --grace-period <time>` gives a realm a new signing key once. Both use the admin API of the running server. (#1209)
- `hearth realm move-users` and `hearth realm copy-users` bring the users of one realm to another realm while Hearth runs, over the new route `POST /admin/realms/{id}/move-users`. A move needs a source realm that is suspended or no longer in `hearth.yaml`. The command names each user who could not move, and goes on where it stopped when it is run again. The user quota of the destination realm counts. A cluster refuses both commands. (#1209)
- A reload logs the changed settings of `hearth.yaml` that need a restart. `hearth config reload` and the reload in the console wait for the result and print it, with the realms and parts that could not be applied. (#1209)
- `"config": "not_applied"` on `/readyz`, the metric `hearth_config_not_applied`, and `config_not_applied` and `config_differs` in `GET /admin/cluster/status` say that a part of `hearth.yaml` is missing or that a cluster node has another file. (#1209)
- A cluster node names the settings of `hearth.yaml` that differ from the other nodes: in its log, in `settings_differ` of `GET /admin/cluster/status`, and in the metric `hearth_cluster_settings_differ`. The clustering guide has a pepper rotation in which every node stays ready. (#1209)
- Registering again, or signing in with the right password, sends a new verification link to an account that waits for verification. The verification page of a sign-in has a button that sends the mail again. (#1209)
- The account page says when no password is set and links to the page that mails a link to set one. (#1209)
- `operational.max_restore_upload_mb`: the largest archive that `POST /admin/backup/restore` accepts (default 1024 MiB; `413` above it). (#1209)
- Helm: `tmpSizeLimit`, the size of `/tmp`, where backups and restores write their archive (default `4Gi`). (#1209)
- `hearth migrate keycloak` and `hearth migrate auth0` have `--config <path>` to read `security.key_encryption_key`; `HEARTH_KEK` takes precedence. An import into a store with encrypted keys works now. (#1209)
- The import report of `hearth migrate` lists the old and the new client ID of each application, renamed roles, users without a password, and the records that are not imported. (#1209)
- Users change their own email address on `/ui/account/email`. Hearth mails a link to the new address, and tells the old address when the change is asked for and when it is done. The link works only in a browser that is signed in to the account. An account that a SCIM directory manages cannot change its address there. (#1211)
- The metric `hearth_raft_log_unencrypted` is 1 while `raft.db` still holds entries that an earlier version wrote in clear text. (#1211)
- `security.system_realm_audit_retention_days`: how long the audit log of the operators is kept. Default `90`, `0` keeps it for ever. (#1212)
- Metric `hearth_storage_old_keys`: the old storage keys that are still needed after a rotation of the master key. (#1212)
- Hearth mails the user when an outside sign-in, for example Google or a SAML provider, is linked to an existing account, as it does when one is unlinked.
- Metric `hearth_connections_refused_per_ip_total`: connections refused because their address was at `operational.max_connections_per_ip` and none of its connections was idle.

### Changed

- **Breaking, TypeScript SDK:** the React provider and hooks moved from `@hearth-auth/sdk` to `@hearth-auth/sdk/react`. The main entry point no longer needs React, so it works in a service without React and in Next.js server code. (#1137)
- **Breaking:** Hearth refuses to load a `hearth.yaml` with an entry that it cannot apply. Start-up, reload, `hearth config validate` and the console's config editor now make the same check. New refusals: a realm name with a character that is not allowed; an application, a protected resource or a login connector that could not be created; a role that uses an undeclared permission; a claim mapping whose `allowed_clients` names an unknown application. This also applies to an application that Hearth already stores: for example, one with an `http://` redirect URI to a public host stops the start. Before you upgrade, run `hearth config validate` of the new version on your file, and correct each entry that it names. (#1144)
- **Breaking:** A duration in `hearth.yaml` must be more than zero and at most 100 years. Before, Hearth ignored an unreadable value in several keys and used the default, and `lockout_duration: 0s` turned the lockout off. (#1144)
- **Breaking:** An unknown key under `email.branding` or inside a claim mapping's `source` is refused, as in the rest of the file. Release gates such as `required_scopes` and `allowed_clients` belong beside `source`, not inside it. The settings editor in the console now offers `accent_color`, `support_email` and `custom_footer_text` for the email branding. (#1144)
- **Breaking:** each OIDC, Google, GitHub and Apple provider has its own callback address, `/ui/realms/{realm}/federation/callback/{provider key}`. Add the new address at each provider before you upgrade, and remove the old one afterwards. If a provider takes only one address, change it right after the upgrade. The addresses without a provider key are removed. (#1162)
- **Breaking:** admin permissions (`hearth.*`) work in the whole realm or not at all. An admin role that a user holds only in one organization no longer opens the admin API, SCIM with an admin token or client registration. On these routes, every other permission held only in one organization is left out too. Assigning a role with a `hearth.*` permission for one organization gets `400`, in the REST API and the console. **Upgrade:** assign such roles for the realm, without `org_id`. (#1163)
- **Breaking:** creating, changing or deleting a first-party app, making an app first-party, and regenerating the secret of a first-party app need `hearth.admin`. A caller with `hearth.clients.admin` alone gets `403`, and keeps full control of third-party apps. (#1163)
- **Breaking:** creating or updating an application with an unknown `trust_level` gets `400`. `first_party`, `third_party` and the names `CLIENT_TRUST_LEVEL_FIRST_PARTY` and `CLIENT_TRUST_LEVEL_THIRD_PARTY` are accepted on both; creation also accepts the numbers `1` and `2`. (#1163)
- **Breaking:** a webhook without an event filter now also gets the events of the identity engine, such as sign-ins and session changes. It no longer gets `token_issued`, `token_refreshed`, `aat_issued`, `transaction_token_issued`, `cross_realm_token_issued` and `agent_delegation`. Name them in the filter to get them. (#1164)
- **Breaking:** `PATCH /admin/realms/{id}/config`, `PATCH /admin/realms/{id}/branding` and `PUT` or `DELETE /admin/realms/{id}/email-templates/{kind}` answer `405`, and the console refuses the same writes. Set these values in `hearth.yaml` and reload. (#1166)
- **Breaking:** the console's config editor no longer writes `hearth.yaml`. It checks a copy, compares it and offers it as a download. Put a hidden secret back before you use the download. (#1166)
- **Breaking:** `hearth config reload` checks the file (`--config`, default `hearth.yaml`) before it sends the signal, and exits with an error when the file does not pass or is not there. (#1166)
- **Breaking:** **the store format is 7.** The data directory has a new file, `MANIFEST`, that lists its files. The first start upgrades a directory of store format 6 in place; an older build refuses it after that. Copy the data directory before the upgrade. Copy a data directory only as a whole and while Hearth is stopped. (#1167)
- **Breaking:** **an access token's header `typ` is `at+jwt`** (RFC 9068), a refresh token's is `rt+jwt` and a capability token's is `cap+jwt`. An API that insists on `JWT` must accept `at+jwt`. Access and refresh tokens from before the upgrade stop working: every user and every app signs in once more, and tokens for scripts and metrics must be made again. Client-credentials and JWT-bearer access tokens now carry `client_id`. (#1168)
- **Breaking:** **`POST /realms/{realm}/register` follows the same rules as `POST /register`.** A registration without `token_endpoint_auth_method` now gets a client secret; a public app must send `"none"`. Unsupported response types and grant types are refused at both. (#1168)
- **Breaking:** **a client that registers itself works for users who sign in only.** `client_credentials`, `jwt-bearer` and `token-exchange` in `grant_types` are refused, and so are the settings `require_pkce`, `trust_level`, `require_consent`, `access_token_authorization`, `declared_scopes`, `consent_spans_orgs`, `mfa_required` and `cors_origins`. An administrator registers such a client through the admin API, the console or `hearth.yaml`. (#1168)
- **Breaking:** **only the signed parameters of a request object count** (RFC 9101). A client that signs some of its authorization parameters and sends others beside `request` must sign all of them. `request` together with `request_uri` is refused. (#1168)
- **Breaking:** **a public client that sends a `client_secret` gets `401 invalid_client`** at the token, revocation and device endpoints, as it already did at PAR and introspection. Stop sending the secret, or register the app as a confidential client. (#1168)
- **Breaking:** **renaming a realm to a name that another realm has is refused as a duplicate.** (#1169)
- **Breaking:** **registering a passkey ID that is already registered in the realm is refused.** (#1169)
- **Python SDK, breaking:** the audience is checked in every mode: when `token.audience` in `hearth.yaml` is not `hearth`, or your clients name a `resource`, set the client's `audience` to that value; without it, introspection and decision mode now answer `401`. `HearthDjangoMiddleware` answers `401` to a bad token also without `HEARTH_PERMISSION`. An unknown mode, an empty or `None` permission for the ASGI and WSGI middleware or `require_permission()`, or an empty `HEARTH_PERMISSION` in the Django settings, raises `ConfigurationError`, and a decision-mode `HearthFastAPIDep` needs a permission. Django's `@require_permission` without a client raises `ConfigurationError` instead of answering `403`. Embedded mode answers `503` when the keys cannot be fetched. (#1170)
- **Python SDK, breaking:** needs Python 3.11 or later. (#1170)
- **TypeScript SDK, breaking:** needs Node.js 20 or later on the server, and Next.js 14.2.25 or 15.2.3 or later for the Next.js helpers. (#1170)
- **Go SDK, breaking:** the module path is `github.com/hearth-auth/hearth/sdks/go/v5`. Change `/v4` to `/v5` in `go.mod` and in every import. (#1170)
- **Go and TypeScript SDKs, breaking:** `FinishWebAuthnAuthentication` / `finishWebAuthnAuthentication` returns the credential ID, the user ID and the sign count instead of an empty token response. (#1170)
- **Breaking:** `POST /admin/groups/{id}/members` answers `403` when the added user, or a user inside the added group, holds an admin permission the caller lacks. **Upgrade:** let an administrator with `hearth.admin` make this change. (#1171)
- **Breaking:** **a sender-constrained access token is sent as `Authorization: DPoP <token>`.** Hearth refuses it as `Bearer`, and refuses an unbound token as `DPoP`, with `401 invalid_token`. Clients that send bound tokens to Hearth must change the scheme. (#1173)
- **Breaking:** **a client with `dpop_bound_access_tokens: true` needs a DPoP proof for token exchange** too. (#1173)
- **Breaking:** **introspection answers `token_type` with `Bearer` or `DPoP`**, not `access`. `aud` is a string for one audience and a list of strings for several. (#1173)
- **Breaking:** `realms.<name>.audit.retention_days` accepts at most `36500`. A server with a larger value does not start. Use `0` to keep audit events for ever. (#1174)
- **Breaking:** an application in `hearth.yaml` without `trust_level` is third party. Its users see a consent page, its tokens carry only what the granted scopes allow, and each token request must name a scope. For your own applications add `trust_level: first_party` to keep the earlier behaviour. Hearth refuses a file in which `trust_level` and `require_consent` contradict each other. (#1175)
- **Breaking:** every key of an application in `hearth.yaml` follows the file on each start and reload, also `client_secret`. The admin API answers `409` to a change of such an application, to a new secret and to a deletion; the console refuses them with a message. Write a secret that you generated for it into the file before you upgrade. (#1175)
- **Breaking:** `cors_origins` takes an origin only as a browser sends it: lower case, no default port, no path. (#1175)
- **Breaking:** `hearth config validate` and the start refuse a realm in `hearth.yaml` whose name is reserved, also when the realm exists already, and an application with `grant_types: []`. See `docs/guides/upgrading.md`. (#1175)
- **Breaking:** a first sign-in through an outside provider creates no account until the provider sets `allow_new_users: true` in `hearth.yaml`, or `auth.registration` admits the person (`open`, or `domain_restricted` with a matching address). Existing linked users are not affected. Before the upgrade, set `allow_new_users: true` on each provider whose new users should get an account. (#1176)
- **Breaking:** **removing a passkey ends all sessions of the user**, on every device. (#1179)
- **Breaking:** **an unused authorization code or device approval ends with the browser session that approved it.** (#1179)
- **Breaking:** **a password link that was sent before the user's access was ended no longer works.** Send a new one. (#1179)
- **Breaking:** **assigning a role or granting a permission in an organization to a user who is not a member of it answers `400`.** Add the user to the organization first. (#1179)
- **Breaking:** `POST /webauthn/auth/complete` answers `401` for a user who is not active, and `403` for a suspended realm or a realm whose `allowed_auth_methods` does not include `passkey`. It answered `200`. (#1181)
- **Breaking:** `POST /webauthn/register/begin` and `DELETE /webauthn/credentials/{credential_id}` refuse a `password` from an account that holds TOTP or a passkey. Send `totp_code` or `assertion`. (#1181)
- **Breaking:** `DELETE /webauthn/credentials/{credential_id}` answers `409` `HEARTH_LAST_SIGN_IN_METHOD` for the last way to sign in. (#1181)
- **Breaking:** an authorization request in a realm with `webauthn_required` sends a browser session that was not opened with a user-verified passkey back to sign in. (#1181)
- **Breaking:** audit events about an organization have the `resource_type` `org` everywhere. The console's organization events, `mfa_requirement_changed` and the SCIM group events said `organization` before, and so did `object_type` in the metadata of a role change in an organization. A search or alert that looks for `organization` finds only events from before the upgrade; look for both. A change of an organization in the console writes one event, not two. (#1180)
- **Breaking:** **`hearth.yaml` no longer takes over a role made by hand that grants other permissions or has another `scope_kind`.** Hearth leaves such a role as it is and names it at the start. Before you upgrade, compare the roles that you want to add to the file with the ones made by hand. Declare such a role with the permissions that it has now, or leave it out of the file until you have renamed or deleted it. Until then, declared roles that have it as a parent and new seed users that get it are not applied either, and the start names them. The same holds for the children of a declared role that Hearth refuses for another reason, for example a chain that is too long. Roles that the file already manages are not affected. (#1183)
- **Breaking:** in a realm with `security.cidr_policy`, an address that the list refuses gets `403` on every page for sign-in, sign-up, recovery, second factors and required actions, on sign-in through an outside provider, on `/webauthn/auth/begin`, `/webauthn/auth/complete` and `/v1/{realm}/auth/magic-link`, and on every page that needs a web session. That session ends. (#1184)
- **Breaking:** in such a realm, an app or device session ends at a refresh when the list refuses the address of the browser that approved it. Sessions from before this version hold no address: they end at their next refresh, and the user signs in once more. (#1184)
- **Breaking:** a network list refuses an address that Hearth cannot read. Put a reverse proxy into `server.trusted_proxies` and let it send `X-Forwarded-For`. (#1184)
- **Breaking:** **a restored realm stays suspended until its restore is complete.** When a record is refused, the realm stays closed and its sign-in pages answer `503`. Restore the same archive again, or unsuspend the realm to open it as it is. (#1185)
- **Breaking:** **`overwrite` with an archive that already restored the realm is refused** (`409`), because it would not bring back the state of the backup. Delete the realm first. (#1185)
- **Breaking:** **a realm cannot be suspended, unsuspended or deleted while a restore works on it** (`409 HEARTH_REALM_RESTORE_RUNNING`), and only one restore works on a realm at a time. (#1185)
- **Breaking:** A cluster whose lowest-ID node starts with data forms only when every node in `cluster.peers` is up and holds a copy of that data. Until then the node logs which peer differs or does not answer, and `POST /admin/cluster/bootstrap` answers `409`. (#1186)
- **Breaking:** `hearth serve` refuses a wildcard `cluster.peer_address` on the lowest-ID node and a wildcard in `cluster.peers[].address`. `hearth cluster members add` refuses it too. (#1186)
- **Breaking:** `hearth backup restore`, `hearth migrate keycloak`, `hearth migrate auth0` and `hearth rbac orphans purge` refuse the data directory of a cluster node (one that holds `raft.db`). Dry runs still work. (#1186)
- **Breaking:** In cluster mode `hearth serve` exits with an error when its Raft core stops, for example on a full disk. Run it under a supervisor that restarts it. (#1186)
- **Breaking:** SCIM answers an error and changes nothing when `userName` and the primary email are different addresses, or when it cannot read the body or an operation. (#1190)
- **Breaking:** SCIM cannot remove an owner or administrator of an organization. It answers `403`. (#1190)
- **Breaking (cluster mode only):** **a write that a node forwarded to the leader can no longer take effect long after its caller got the answer "unknown outcome", and replace newer confirmed writes.** The leader refuses a forwarded write or membership change that arrives after the forwarding node stopped waiting. The metric `hearth_cluster_forwarded_writes_total` has a new outcome, `too_late`, counted by the leader. With a `cluster:` section the server no longer starts when `operational.request_timeout_secs` is not more than 3 s longer than `cluster.write_timeout_ms`: with a request timeout of 13 s or less and the default write bound, or with `write_timeout_ms` of 27000 or more while the request timeout is not set. `hearth config validate` names the smallest value. (#1195)
- **Breaking:** an address that `claim_mappings` takes from another claim than `email` counts as unverified, unless `email_verified` is mapped too. (#1196)
- **Breaking:** an account holds one identity of each provider. A second one is refused until the first is unlinked. (#1196)
- **Breaking:** a provider whose `issuer` (SAML: `entity_id`) or `type` changes loses the links to its accounts. Check the value before you restart; the links do not come back. (#1196)
- **Breaking:** a connection without a request for 75 seconds is closed. An HTTP/2 client gets a `GOAWAY` first; a proxy that opens a new connection then is normal. `operational.header_read_timeout_secs` no longer closes an idle HTTP/1.1 connection. Keep idle connections in a load balancer for less than 75 seconds. (#1199)
- **Breaking:** token exchange refuses a `requested_token_type` other than `urn:ietf:params:oauth:token-type:access_token` with `400 invalid_request`. Leave the parameter out, or send that value. (#1206)
- **Breaking:** `allowed_auth_methods` now covers sign-in through a provider. Before you upgrade, add `federation` to the list of every realm that sets the list and has providers. Otherwise Hearth does not start, and names the realm and the setting. A realm without the list needs no change. (#1208)
- **Breaking (SDKs):** the realm is addressed by its name under the issuer, with no `X-Realm-ID` header. A realm setting in the form of a UUID is refused at construction; the admin client takes the UUID and refuses a name. `CheckPermission` and its siblings report a wrong configuration as an error. (#1208)
- **Breaking:** `hearth config validate`, start and reload refuse a requirement that no method in the realm's `mfa_methods` can meet: `webauthn_required` without `webauthn`, and `mfa_required_roles` or an application with `mfa_required: true` without `totp` or `webauthn`. For an organization, or an application outside `hearth.yaml`, the admin API and the console answer `400`. The start and a reload warn about such a requirement that is stored already. (#1208)
- **Breaking:** Hearth refuses an agent whose owner is disabled, suspended or deleted. (#1209)
- **Breaking:** a token exchange accepts only the caller's own tokens and the tokens of an application that lists the caller in `token_exchange_clients`. A token that names no client is refused. An `actor_token` without a `scope` allows nothing. For another resource, only the scopes that this resource defines stay. (#1209)
- **Breaking:** `POST /v1/approval-requests` takes the delegated token of the agent and the `parameters` of the call, and no `agent_id`. An approval covers one call with exactly these parameters. An approver no longer gets the capability token; the agent reads it with `GET /v1/approval-requests/{id}`. (#1209)
- **Breaking:** after a trust policy that names the system realm expires, it permits nothing. `source_realm_id` of a trust policy must be the system realm. (#1209)
- **Breaking:** `agent_auth.capabilities.identity: false` also refuses the sign-in of every agent. A start with agents in the store logs one warning with their number. Hearth refuses to start when `approval` or `advanced` is on and `identity` is off. With `--dev`, an explicit `false` stays off. (#1209)
- **Breaking:** a connector, role or permission that came from `hearth.yaml` is switched off when the file does not name it any more, also when its whole block is missing. It returns with its entry. When a connector leaves the file, the sessions that began through it end; the links between it and your users stay. (#1209)
- **Breaking:** `hearth.yaml` is refused for more mistakes. Run `hearth config validate` with the new version before the upgrade. It refuses: (#1209)
  - a name that is written twice, `applications` beside `oauth_clients`, two groups with one slug, and a second declaration of a role;
  - a role with an unknown parent, a `hearth.*` permission, an unknown `scope_kind`, the name of a built-in role (use it as a parent instead), or a name with other characters than letters, digits, `.`, `_` and `-`;
  - an identity provider that lacks a value, has an empty client ID, or has an endpoint that is no web address;
  - a claim mapping that gives a role or group the user does not hold, or that has the target `token_type`, `fid` or `org_groups` (rename the claim);
  - a seed user with an address, password or role that is not accepted;
  - a `server.bind_address` that is not an IP address, a `server.default_realm` that is not declared, and unusable keys.
- **Breaking:** a realm setting above its limit is refused: 36500 days for each duration, 1 EiB for `quotas.max_disk_bytes`. If passwords never expire, leave `max_age_days` out. (#1209)
- **Breaking:** `hearth config reload` exits with `1` when the server did not load the file or could not apply a part of it. (#1209)
- **Breaking:** the end of a sign-in ends the apps opened from it. This holds for a sign-out, RP-initiated logout, a session that the user or an administrator ends, and the limit of concurrent sessions. Each app gets a logout notice. A user who signs in again in the same browser keeps the apps; another user ends them. An app that has to work while the user is signed out uses client credentials. (#1209)
- **Breaking:** a lower `session_ttl`, `session_idle_timeout_secs` or `session_absolute_timeout_secs` applies to existing sessions at their next use. Switching on an idle limit ends sessions whose last recorded use is older. (#1209)
- **Breaking:** the absolute limit of an app's session counts from the user's sign-in. An app that is opened late gets the time that is left. (#1209)
- **Breaking:** an invitation is accepted only by the owner of the invited address. A person with an account must be signed in to it (`HEARTH_INVITATION_REQUIRES_SIGN_IN`); a new person sets a password. (#1209)
- **Breaking:** in a realm with `mode: invite_only`, registration needs the token of an open invitation for the same address, and accepts that invitation. (#1209)
- **Breaking:** a used password reset link or magic link activates an account that waits for verification. If the address was never verified, the sign-in methods set before are removed. An account that a magic link creates has a verified address. (#1209)
- **Breaking (library users):** `RegisterUserResponse` has an optional `verification_token` and the field `mail`, which names the mail to send. (#1209)
- **Breaking:** only the leader applies `hearth.yaml`, and each file once. `realms` (without `web`), `auth` and `email.branding` must be the same on every node; a node with another file is not ready. (#1209)
- **Breaking:** a cluster node whose issuer or password pepper does not fit the other nodes is not ready. `/readyz` answers `503` with `config_differs` and the name of the setting. While you change the issuer on one node after the other, do not wait for a node to become ready. (#1209)
- **Breaking:** a rolling upgrade is not possible. Stop all nodes of the cluster, then start them all on this version. A follower whose leader does not know the new peer call answers audited writes with `503` and `HEARTH_CLUSTER_UNAVAILABLE`, and a leader refuses an audited write of a node that sends no deadline. (#1209)
- **Breaking:** the first start of a cluster needs every node named in `cluster.peers`, also when their stores are empty. If a machine is missing, remove it from `cluster.peers` on every node. (#1209)
- **Breaking:** a node without `raft.db` does not start when one of its `cluster.peers` already belongs to a cluster; the process ends with the reason. Replace a member that lost its data directory by a new node ID with `hearth cluster members replace`; set `cluster.join_existing` on a new node. (#1209)
- **Breaking:** `POST /admin/backup/restore` accepts at most 1 GiB unless `operational.max_restore_upload_mb` is raised. Before, it was 4 GiB. `hearth backup restore` has no such limit. (#1209)
- **Breaking:** a restore refuses an archive that was packed again with PAX headers, or compressed with `zstd --long` or `--ultra`. Use `tar --format=gnu` and a normal compression level. (#1209)
- **Breaking:** `POST /admin/users/import` follows the user quota, the reserved addresses, the attribute definitions and the default required actions of the realm. A line that breaks one of them fails, the others are imported. The audit log names the administrator who imported the users, not the system. (#1209)
- **Breaking:** `hearth migrate` stops before it writes anything when a role has the name of a built-in role, or when two roles would get the same name. It ends with exit code 1 when an item of the file failed; the rest is imported. (#1209)
- **Breaking:** members of an imported Auth0 organization are plain members. The report names the roles that each one had. (#1209)
- **Breaking:** the first start writes `raft.db`, identity providers and webhooks in a new form that an earlier version cannot read. Copy the data directory of the stopped server before the upgrade: the copy is the only way back to the earlier version. (#1211)
- **Breaking:** `hearth migrate rotate-pepper` needs `--config <path>`, to know the active and the previous pepper version. It exits with `0` only when every password has the active pepper and no earlier password needs the previous one, with `1` when some do not, and with `2` on an error. (#1211)
- **Breaking:** one change through the REST admin API writes one audit event, not two, and `metadata.via` is `admin_api` for the `/admin` routes and `POST /clients`. Before, `POST /clients` said `clients_api` and role changes said `api`. `POST /users` still says `user_api`. The event of a bulk change of users has the number of users as `resource_id`; it was `batch:<number>`. Stored events keep the old form, so queries and alerts have to look for both. (#1211)
- **Breaking:** `raft.db` has the mode `0600`. A job that copies the data directory of a cluster node has to run as the user that runs Hearth, or as root. (#1211)
- **Breaking:** the `django` extra of the Python SDK needs Django 5.2.20 or later. (#1211)
- **Breaking (library users):** `initiate_email_change` takes the access generation that was read before the proof, `confirm_email_change` returns `ChangedEmail`, the identity engine trait has new methods, and `credential_scan_prefix_for_migration` is now `credential_prefix`. (#1211)
- **Breaking:** `post_logout_redirect_uris` are checked when they are set, by the same rules as `redirect_uris`: absolute; `https`, or `http` for a loopback host; native custom schemes; no fragment; no wildcard. The admin API refuses an invalid value with `400`. A `hearth.yaml` with an invalid value no longer starts. A stored value, or one restored from a backup, stays until the field is set again.
- **Breaking:** `GET /v1/me/permissions` answers only for the organization in the caller's token (`oid`). `org_id` may repeat that organization; any other one, or any `org_id` with a token without `oid`, is refused with `403`. To read the permissions in another organization, get a token for it.
- **Go SDK, breaking:** the middleware answers `503` when Hearth's keys cannot be fetched, and every `401` from gin and echo has a `WWW-Authenticate` header. New: `Client.AuthenticateToken`, `RefusalResponse`, `ErrNoToken` and `JwksCache.GetKeyContext`. (#1139)
- **Breaking:** **The daily prune covers the audit log of the system realm.** Events older than 90 days are deleted at the first prune after the update, unless a period was set with the old `PUT …/audit/config` route: that one still applies. To keep them longer, put `security.system_realm_audit_retention_days` into the file with which the new version starts for the first time, on every node of a cluster. (#1212)
- Every `/admin` route that refuses a grant because the caller does not hold the permission has the same `error_description`: "this grants a permission the caller does not hold". Granting a role or group that does not exist in the realm gets `404`. (#1163)
- The setup wizard no longer creates a realm. It shows how to declare one in `hearth.yaml`. (#1166)
- **Hearth refuses to start when an SST or the write-ahead log is missing or was replaced.** Before, deleted data could come back or acknowledged writes could be missing without a message. (#1167)
- **A restart uses a bounded amount of memory**, whatever the size of the write-ahead log. (#1167)
- **TypeScript SDK:** `HearthApiClient` and `AdminClient` requests end after 10 s; `httpTimeout` sets another limit. (#1170)
- **Go SDK:** `Bootstrap` has a time limit of 10 s. (#1170)
- An edit of a role's parents, or nesting a group, that would make a chain of more than 10 levels answers `413`, also when the long part is below the changed role or group. Before, the edit was stored and the users at the lower end got no tokens. (#1171)
- An install with `oidc.issuer` and no `onboarding.base_url` now sends another callback URL to external identity providers: the issuer's address, where it sent the listener's before. If you registered the old one at the provider, change it there. (#1172)
- A request with more than one `DPoP` header is refused with `invalid_dpop_proof`. (#1173)
- A public client that sends a proof with a refresh gets a bound grant from then on. (#1173)
- An `RS256` client gets `RS256` logout tokens, signed like its ID tokens. Until now they were `EdDSA` for every client. (#1173)
- A refresh that asks for a scope the user did not grant at sign-in is refused with `400 invalid_scope`. (#1173)
- `prompt=none` with an `id_token_hint` of another user answers `login_required`, and `prompt=none` with another value answers `invalid_request`. (#1173)
- `verification_uri` in a device answer contains the realm name. (#1173)
- Clients with a `backchannel_logout_uri` get a notice each time a session ends, not only at `/end_session`. (#1173)
- `state` is optional in an authorization request with `code_challenge` or `nonce`. (#1173)
- An authorization request without a required `scope` gets an error that names the parameter. (#1173)
- A new or changed redirect address with a user name or a backslash is refused. (#1173)
- Webhooks, federation and logout notices no longer go to multicast or 6to4 addresses, to Teredo or IPv4-translated addresses, or to a private address behind a NAT64 address. (#1173)
- An account without a password or passkey is connected to a provider through a link mailed to its own address. (#1176)
- Disabling a user who is already disabled ends any session that is still open. (#1179)
- Suspending a realm answers with an error when a session could not be ended. Repeat the request. (#1179)
- A user who holds a passkey and e-mail codes is asked for the passkey, not for an e-mail code. (#1181)
- A password change on the account page asks for the second factor of a user who holds one. Unlinking an outside sign-in asks for a proof. (#1181)
- The ID token of a code that a bearer token authorized carries `auth_time`, the time of the sign-in that the token comes from. (#1181)
- The `realm_deleted` event of a large realm is written before the deletion starts, not after it ends. The deletion does not start when the event cannot be written. (#1180)
- A role in `hearth.yaml` may have at most 10 levels of parents, the limit the admin API uses. `hearth config validate` reports a longer chain. (#1182)
- A reload of `hearth.yaml` logs a warning with the number of holders a changed role takes over a token limit. (#1182)
- **A restore checks all realms of the archive before it writes the first one**: every record, the names in the target, and the realm settings. Password hash costs below today's minimum are raised to it, and the report says so; stored passwords keep working. Costs above the limit are refused. (#1185)
- **`POST /admin/backup` and `POST /admin/backup/restore` stop before the disk is full.** A restore, over HTTP or from the command line, also needs twelve times the size of the unpacked records free on the volume of the data directory. If there is less, it says how much it needs and changes nothing (`507` over HTTP). (#1185)
- **`hearth backup restore` prints the users, rights and conflicts of its report to standard output** and no longer writes them to the log. (#1185)
- `POST /admin/cluster/transfer-leadership` answers `409` while a step-down is already running. (#1186)
- A SCIM `PUT` or `PATCH` without `active` keeps the user's status, and `active` can be the text `"True"` or `"False"`. A `PATCH` changes only the attributes it names. (#1190)
- A SCIM provisioning token can create a user again under the address of a deleted user. (#1190)
- Where a second factor is required, removing the authenticator app on the account page starts a replacement. The old app works until the new one is confirmed. (#1191)
- `link_existing_accounts: auto` asks for a proof before it links the account of an administrator. (#1196)
- A SAML sign-in with a transient `NameID` is refused, unless `attribute_map` maps `external_sub` to an attribute that stays the same. (#1196)
- A user who still has to verify the e-mail address does that before setting up a second factor. (#1207)
- `--dry-run` of the importers shows the same report as the import. The report names what is left open. (#1207)
- Unlinking an outside account signs the user out on all devices, the browser in hand included. (#1208)
- Sessions that began through a provider end when the provider leaves the configuration or its issuer changes. (#1208)
- A SAML sign-in ends no later than the `SessionNotOnOrAfter` of the provider's answer. An answer whose session is over is refused. (#1208)
- The audit events of a provider sign-in, a new account and a new link name the Hearth user as the actor, with the provider's user ID in the details as `external_sub`. (#1208)
- At most 512 identity calls and 256 write requests to the admin API and the hosted pages run at once, and 1,024 more of each wait. Above that a request is answered `503` with `Retry-After`, and nothing was written. (#1208)
- The first start on a data directory of an earlier release, and the first offline command on it, checks that every user is in the user lists. If not, Hearth stops without changing anything and names the way to repair it. This concerns data directories that were first used with a release before 4.10.0. (#1208)
- A restart opens no new setup page when the first administrator was created but never confirmed the address. Use the link in the file `.verification_url` in the data directory, or `hearth admin create`. (#1208)
- A delegated token carries the tool permissions that its scopes name and that the user holds now, and no other permission. A refused tool call names the missing permission. (#1209)
- `POST /oauth/authorize` counts a permission through a tool group, as `POST /v1/tools/invoke` does. (#1209)
- A scope that is taken from the `declared_scopes` of a third-party app is left out of its next tokens and of Hearth's answers. (#1209)
- Hearth suspends an agent after more than 1,000 authenticated requests in 60 seconds, counted on every path that serves it. (#1209)
- After a reactivation, an agent that was suspended less than 60 seconds ago gets no token yet: the request answers `503 temporarily_unavailable` with `error_code: agent_not_ready` and `Retry-After`. (#1209)
- Tool denies no longer count against the limit on permissions in a token. (#1209)
- A single server starts when a part of `hearth.yaml` cannot be applied, for example a role that clashes with one made by hand. It names the part and keeps what is stored. A change that takes something away is not in force until its part is applied. (#1209)
- `hearth config validate` lists all removed keys at once. (#1209)
- `session_max_concurrent` counts sign-ins only. (#1209)
- Browsers stay signed in when the server restarts. The secret that signs the browser cookies is now stored, encrypted with the storage key when one is set. The update to this version signs browsers out one last time. (#1209)
- A password older than `password_policy.max_age_days` no longer locks the user out: the sign-in leads to the page that sets a new one. (#1209)
- A refused password sign-in is answered at a multiple of 500 ms after the request. (#1209)
- `max_users` is checked for every way to create a user. (#1209)
- Registering an address that has an account sends its owner a mail that points to the sign-in page. A recently deleted address gets no mail. (#1209)
- Deleting a user withdraws the open invitations to that address. (#1209)
- Creating a user in the console writes one `user_created` event and one `credential_set` event, no longer a `user_updated` event too. (#1209)
- Approving the consent page with no scope selected refuses the request: nothing is stored, and the app gets `access_denied`. (#1209)
- A new or changed redirect URI must start with a valid scheme (a letter, then letters, digits, `+`, `-` or `.`). (#1209)
- The admin API checks the caller before it looks at the request. A request without the needed permission gets `401` or `403`, also when its body or query is malformed. Bodies over 1 MB and JSON that is nested too deep are still refused first. (#1209)
- Docker Compose: `/tmp` is the volume `hearth_tmp` instead of 64 MiB of memory. (#1209)
- In a container, the hot tier is sized from the memory limit of the container. (#1209)
- Hearth stops storing new data shortly before the volume of its data directory is full. Such calls answer `503` with `HEARTH_DISK_FULL`. Deletions and calls that end access still work, and writing goes on by itself when there is space again. `/readyz` shows `disk_full`; new metric `hearth_storage_disk_full` and alert `HearthDiskFull`. In a cluster the leader decides by its own disk. (#1209)
- The old address of a user stays reserved for 90 days when the address changes, by the user, an administrator or SCIM. No other account can change to it in this time. (#1211)
- The background cleanup deletes the reservation of a deleted user's address after the 90 days. Before, it stayed until the address was used again. (#1211)
- A refused return from an outside provider is recorded: `saml_login_failed`, or `login_failed` with the method `federation`, each with the address and a `reason`. `saml_login_failed` shares the limit of recorded failed sign-ins. Begun provider sign-ins have a limit of the same size, 600 per realm and server in 10 minutes. (#1211)
- Audit retention and the removal of expired sessions run also on an almost full disk. (#1211)
- The background cleanup covers every kind of data that expires, in every realm and in the system realm, and goes on until nothing expired is left. (#1212)
- Approval requests are deleted 90 days after they were decided or expired, invitations 90 days after they expired, webhook deliveries after 30 days. (#1212)
- Deleting a webhook deletes its delivery records. (#1212)
- When the clock is more than a day ahead of the last cleanup, Hearth deletes nothing by age for about a day and logs a warning. A server that was switched off for long cleans up a day later. (#1212)
- After a password change on the account page, and after removing the authenticator app, the user goes to the sign-in page with a message. The answer is a redirect (`303`) instead of a page. (#1212)
- When a client address has reached `operational.max_connections_per_ip` (default 64), a new connection replaces the connection of that address that has been idle longest. Before, the new connection was closed. A connection with a running request is never closed for another; an HTTP/2 client gets a `GOAWAY` and 5 seconds to move. If no connection is idle, the new one is still closed; this is now logged as a warning, at most once a minute for each address.
- Hearth remembers the ID of an agent transaction (`txn_id`) until 24 hours after its transaction token expired, instead of for ever. Until then, a second token for the same ID is refused as before; after that, the ID can be used again. The background cleanup deletes the old records, those of earlier releases included.

### Removed

- **Breaking:** The `/v1/spiffe-mappings` routes and the `HEARTH_SPIFFE_*` error codes. Nothing used the stored mappings to sign an agent in. (#1161)
- **Breaking:** `realms.<name>.organizations`. Hearth refuses a file that holds it. Remove the block and manage organizations with `/admin/organizations`, the console or SCIM. Existing organizations stay as they are. (#1166)
- **Breaking:** **session versions are gone.** Removed: `GET /oauth/session-versions`, `GET /oauth/session-versions/snapshot`, `POST /admin/sessions/{id}/sv-bump`, `POST /admin/realms/{id}/sv-bump-all`, the `sv` claim, the `hearth.sv_feed` permission and the error code `HEARTH_SESSION_VERSION_DISABLED`. No setting could switch them on. To cut off access at once, use the `introspection` or `decision` mode. (#1168)
- **Breaking:** **the pre-token webhook is gone**, with its realm setting and the error code `HEARTH_PRE_TOKEN_WEBHOOK_FAILED`. No setting could configure it. Use a claim profile to put user attributes in a token. (#1168)
- **Breaking:** **`PUT /ui/admin/api/realms/{realm}/audit/config` is gone.** It answered for the system realm only. Set the period of that realm with `security.system_realm_audit_retention_days` in `hearth.yaml`; a period already set with the route applies until this key is set. For every other realm use `realms.<name>.audit.retention_days`. (#1168)
- **TypeScript and Python SDKs, breaking:** session-version tracking (`sessionVersions`, `SessionVersionCache`, `svSnapshot`/`sv_snapshot`, `svDelta`/`sv_delta` and their types and errors). Use introspection or decision mode to see a revoked session at once. (#1170)
- **Go SDK, breaking:** session-version tracking (`WithSessionVersions`, `SessionVersionCache`, `SessionVersionConfig`, `Client.SessionVersionCacheAge`, `Client.Stop` and their types and errors). (#1170)
- **Breaking:** the agent API keys: `POST /v1/agents/{id}/credentials/keys`, `GET /v1/agents/{id}/credentials` and `DELETE /v1/agents/{id}/credentials/{cred_id}`, and the calls `CreateAgentApiKey`, `ListAgentCredentials` and `RevokeAgentCredential` with their generated Go and TypeScript types. No endpoint accepted these keys. Use `POST /v1/agents/{id}/login/secret`. (#1209)
- **Breaking:** the separate approval webhook. A normal webhook receives `approval_requested`. (#1209)
- **Breaking:** `realms.<name>.archive_drop`, `realms.<name>.rotate_signing_key` and `token.signing_key_rotation_grace_period`. Use `hearth realm delete` and `hearth realm rotate-signing-key`. (#1209)
- **Breaking:** `realms.<name>.migrate_from`, `copy_from` and `migrate` (with `migrate.users` and `migrate.applications`). A file with one of them is refused. After a finished move, only remove the keys. Finish an open one with 4.18.7, or remove the keys and run `hearth realm move-users` or `copy-users` after the upgrade. (#1209)
- **Breaking:** `oidc.enforce_nonces` and `oidc.require_pkce_for_confidential_clients`, which had no effect. (#1209)
- **Breaking:** the provider type `microsoft`, which accepted every tenant. Use `type: oidc` with the `issuer`, `authorization_endpoint`, `token_endpoint` and `jwks_uri` of your tenant, and keep the provider key. The issuer changes with it, so the links of your users end, and each user links the provider again. (#1209)
- **PHP SDK:** it is not supported and gets no releases. Use an OpenID Connect library in a PHP application. (#1170)
- `hearth config reload --url`. It never worked. (#1172)
- The checkbox "Require user consent" in the console's application forms. It had no effect; the trust level decides. (#1212)

### Fixed

- `hearth.yaml`: a value from an environment variable is no longer cut off at a ` #` without a warning in three cases. In an unquoted value after other text and a space, the start is now refused (`--dev` warns): put the whole value in double quotes. In a list entry after a `|` or `>` text, and after a double-quoted value with a `\` at the end of a line, the value arrives unchanged. (#1223)
- `hearth.yaml`: an empty reference before another one no longer changes how that value is read. (#1223)
- An empty `email.mailtrap.api_key` is refused at startup also when another mail transport is in use, as for the other mail services. (#1223)
- A token request that the rate limit refused is let in after the time in `Retry-After`. The time was up to one second too short. (#1223)
- A sub-admin who edits or deletes a role that many other roles inherit from gets the answer quickly also in a realm with many extra organization roles. The check read all of them again for each inheriting role. (#1223)
- **Python SDK, breaking:** `introspect()` raises `IntrospectionError` when the endpoint cannot be reached or its answer is not valid. Code that caught `httpx`, JSON or `pydantic` errors there must catch `IntrospectionError`; the first error is in `.cause`. (#1212)
- **Go SDK:** concurrent calls share one discovery or JWKS fetch, and a call returns when its context ends. (#1139)
- An application can change to the device code grant without redirect URIs, in `hearth.yaml` and through the admin API. An update that leaves an application without a redirect URI is refused, unless it also has the device code, client credentials or JWT bearer grant. In `hearth.yaml` every application with the authorization code grant needs one. (#1144)
- A tool that is denied to a user stays denied in a token whose scope lists permissions. (#1161)
- `GET /v1/agents` with a filter and `GET /v1/approval-requests` return every match, also when more than one page of other rows comes first. (#1161)
- `sign_authn_requests: true` on a SAML provider signs the requests, and the SP metadata says so. Before, the setting had no effect. (#1162)
- The admin page of a SAML provider shows its ACS address, not an OIDC callback address. (#1162)
- SAML responses whose signed attributes use two prefixes for one namespace verify. (#1162)
- A provider sign-in works when the browser sends its cookies in more than one `Cookie` header, as HTTP/2 allows. (#1162)
- Renaming a role keeps the members who hold it as an extra organization role, and the list of extra roles shows the new name. A member who lost a role through an earlier rename does not get it back: add the role again. (#1163)
- Updating an application with `trust_level` as the Python SDK sends it no longer turns a first-party app into a third-party one. (#1163)
- Two role changes at the same time on one node no longer leave two roles with one name, or a name that cannot be used again. (#1163)
- The audit chain stays verifiable when the server and its admin API write events at the same time. A chain that an older version split stays "not ok"; see the upgrade guide before you upgrade. (#1164)
- A restore through the admin API is recorded also when the caller disconnects, and its events name the admin. (#1164)
- Webhook deliveries that wait for a retry are no longer lost when Hearth restarts. A receiver can get an event twice; use the event `id` to recognise a repeat. (#1164)
- Hearth stops gracefully also when the stop signal comes right after the start. (#1164)
- The sign-in, registration and password pages show the theme, colour and logo of their realm. (#1166)
- The mail of the `VERIFY_EMAIL` action uses the realm's template and branding. The mail with a sign-in code names the configured lifetime of the code. (#1166)
- **Hearth refuses a data directory with store files but no `FORMAT` file.** A build older than 4.10.0 left such a directory, and so does an incomplete copy. (#1167)
- **A read error while Hearth lists its data directory stops the start** (or fails the memtable flush) instead of being skipped. (#1167)
- **A failed memtable flush or compaction no longer leaves a partial file behind.** The start frees leftover partial files before it repairs the write-ahead log. (#1167)
- **Hearth no longer cuts off intact WAL records behind a damaged region of more than 32 records.** It refuses to start and leaves the file unchanged. (#1167)
- **A WAL that ends in zero bytes after a power loss no longer stops the start.** (#1167)
- **A node that met a WAL write fault while other writes were waiting starts again after a restart**, and a write that was refused because of the fault no longer comes back in part. (#1167)
- **An interrupted first start no longer leaves an empty `hearth.keys` file** that blocks the next start. (#1167)
- **A disk error that stops the start names the data directory** and, for a full disk, a read-only file system or missing permissions, what to do. (#1167)
- The OAuth endpoints behave the same at the root and under `/realms/{realm}`: CORS headers for registered origins, token and session metrics, and error answers. The endpoints that existed only at the root now also answer under `/realms/{realm}`. (#1168)
- `POST /as/par` accepts a push whose parameters are all in the request object. (#1168)
- `max_age` counts in a request object and in a pushed request. A pushed or signed request that needs a new sign-in finishes after it (#829). (#1168)
- The JSON form of `POST /authorize` refuses a pushed `prompt` of `login`, `consent` or `select_account`, and a user with a pending required action, instead of issuing a code. (#1168)
- `PATCH /admin/applications/{id}` refuses an empty `grant_types` list, an empty `redirect_uris` list for an application that needs one, and an unknown `access_token_authorization`, instead of answering `200`. The enum spellings in the OpenAPI file are accepted. (#1168)
- **"Use a recovery code instead" works on the two-factor page.** The link opened a page that did not exist. It now opens a form for one recovery code, and a wrong code leaves a form that can be sent again. (#1168)
- **The console's audit routes work for every realm.** `GET /ui/admin/api/realms/{realm}/audit/config`, `POST …/audit/prune` and `GET …/audit/events` refused every realm except the system realm. They now act on the realm in the path. `POST /ui/admin/test-email` works again too. (#1168)
- **A refresh refused with `503` `HEARTH_CLUSTER_UNAVAILABLE` no longer spends its token.** A retry with the same token works. (#1169)
- **A refused user update no longer moves the e-mail address.** To repair an account that an earlier version left half-changed, send the address change again. (#1169)
- **A user update no longer overwrites a change made at the same moment**, for example a disable during a rename or an e-mail verification. (#1169)
- **One e-mail address, realm name or organization slug can no longer be registered twice at once.** The 90-day hold on the address of a deleted user now also applies when another user changes to it. (#1169)
- **A settings change no longer undoes a suspension or deletion** of a realm or organization made at the same moment. (#1169)
- **Nodes that start together all apply the whole `hearth.yaml`.** Before, a node could stop at the first object that another node had just created, and protected resources, roles and groups could be stored twice. (#1169)
- In a cluster, a node that restarts after a crash or a failed disk write gives a repeated conditional entry the same answer as the other nodes. (#1169)
- **Python SDK:** `@require_permission` for Django uses the `HEARTH_*` settings, and the ASGI middleware no longer fetches keys on the event loop. A process runs at most 40 of its checks at one time. (#1170)
- **TypeScript and Python SDKs:** `updateClient` / `update_client` stores the trust level and the access-token authorization mode that it is given. (#1170)
- **Go SDK:** a confidential client can log in, refresh and use the device flow. (#1170)
- **TypeScript and Python SDKs:** a confidential client can use the device flow, and client secrets with special characters work for introspection. (#1170)
- **Python SDK:** `poll_device_token` sends the client secret only with the client ID that it belongs to. (#1170)
- **Python SDK:** `webauthn_register_begin` and `webauthn_register_complete` send the user's access token (new `access_token` argument, or the client's own). (#1170)
- **TypeScript SDK:** browser logout ends the Hearth session also when `HearthApiClient` has the server root; a duplicated tab no longer signs the user out; a callback is refused when no login is running; a scheduled refresh that fails is tried again, and a refused refresh token ends the local session. (#1170)
- **Python SDK:** a public client can sign in and refresh: `complete_login`, `exchange_code` and `refresh_tokens` need no client secret. (#1170)
- **Go and Python SDKs:** the middleware accepts the `bearer` scheme in any letter case. (#1170)
- **TypeScript, Python and Go SDKs:** `completeLogin` refuses an empty code verifier. (#1170)
- Lists of roles, role holders and group members no longer leave out one entry per page. A backup reads these lists too. (#1171)
- The console offers every role of a realm, not only the first 200, and a large group says how many members are not shown. (#1171)
- A reload of `hearth.yaml` that moves a parent within a chain is applied also when a role in the file has to wait for one that comes later. (#1171)
- `helm uninstall` keeps the data volume. Upgrade an existing release to this chart version first. Delete the PVC yourself when you want the data gone. (#1172)
- A TLS certificate and key that do not match are refused with a clear error. A reload keeps the working pair. (#1172)
- `hearth backup restore` says when the restored files do not belong to the service user, and prints the command that corrects it. The guides include the step. (#1172)
- `hearth config reload` finds a server whose data directory is not `./data`, reading `storage.data_dir` from the file that it checks, prints its result, and does not signal a process that is not the server. (#1172)
- Links in mails use `oidc.issuer` when `onboarding.base_url` is unset. (#1172)
- The per-minute limit of the OAuth endpoints counts a request against a client only after that client has authenticated, and against the source address otherwise. **Set `server.trusted_proxies` before you upgrade if Hearth runs behind a proxy**: without it every request counts against the address of the proxy, so all public apps and all failed requests share one limit. Hearth now warns at start-up when the setting is empty, also on a loopback listener. (#1173)
- After a password lockout ends, a user has all attempts again. The count also starts again after a password reset and when an administrator sets the user to active through the admin API, which also ends a second-factor lockout. (#1173)
- `expires_in` is the real lifetime of the token, and an access token ends no later than its session. (#1173)
- `/userinfo` returns every configured claim, and keeps the type of each value. (#1173)
- A device sign-in gives the same ID token claims as a browser sign-in. (#1173)
- `prompt=none` without a session answers `login_required`, and a pushed or signed request can be finished after the sign-in. (#1173)
- A pushed request from an old session no longer ends with `login_required` when the app needs a factor set-up: the user signs in, sets up the factor and comes back to the app. (#1173)
- Loopback IP redirect addresses match on any port. (#1173)
- `POST /end_session` accepts a form body. (#1173)
- A sign-out from the Hearth pages loads the front-channel logout frames of the apps. (#1173)
- A silent request that needs a second factor no longer signs the browser out. (#1173)
- An audit retention of more days than have passed since 1970 (about 20,800) deletes nothing. In 4.18.7 a prune by hand (`POST /ui/admin/api/realms/system/audit/prune`) with such a period deleted the whole audit log of the system realm: do not run it before the upgrade. (#1174)
- The audit chain check, retention, the audit row limit and the export follow the order in which events were recorded. A changed server clock no longer makes the check answer `false`, and a backup of such a log can be restored. The check no longer reports an event written while it runs. (#1174)
- Removing the whole `applications` block of a realm archives its applications. (#1175)
- A realm that is suspended takes all settings of the file. (#1175)
- After a panic during a write-ahead-log write, `/readyz` and the write-fence metric now report that the node refuses writes (reasons `panic_in_log_write`, `panic_in_flush`, `panic_in_memtable_write`). Restart the node to recover. A panic elsewhere no longer blocks later requests for the same key or realm. (#1178)
- A write is no longer answered with success when the writer that committed it stopped with a panic. (#1178)
- A request that stops between queueing a write and waiting for it no longer blocks every later write. (#1178)
- A panic while the server handles one request no longer stops the process: that request gets a `500` answer. Webhook dispatch, audit pruning and configuration reload go on after a panic too, and a cluster node whose Raft core has stopped fails `/readyz`. (#1178)
- Dates, page sizes and expiry times outside the supported range are refused or clamped instead of failing the request. (#1178)
- The OTLP HTTP exporter sends traces instead of failing on its first batch. (#1178)
- `operational.*_secs` above 100 years and `password_policy.max_age_days` above 36,500 are refused at start. (#1178)
- A long group name outside ASCII in `hearth.yaml` gets a shortened slug instead of failing the start. (#1178)
- Sign-in no longer ends in an error or a circle for a user whose factors are a passkey and e-mail codes, whose only first step is a mailed link, or whose realm changed `mfa_methods`. (#1181)
- When a realm removes `totp` or `webauthn` from `mfa_methods`, a user who holds only that factor can use it once more to set up an offered method. A user who cannot use it needs an administrator to reset their second factors. (#1181)
- A sign-in no longer ends in an error page when the realm turns on `webauthn_required` between the password and the TOTP code. (#1181)
- A realm that offers only passkeys lets users register one during sign-in. (#1181)
- A second factor set up during an OAuth sign-in is recorded in the ID token's `amr` and in the browser session. (#1181)
- The account and set-up pages offer the passkey algorithms ES256 and EdDSA. They offered RS256, which Hearth refuses at registration. (#1181)
- Audit events of changes in the admin console, of group, role and webhook changes through the admin REST API, and of a user import name the admin who made them. (#1180)
- **Role, group and assignment changes made at the same moment no longer undo each other**, on all nodes of a cluster. A removed permission stays removed, a deleted role stays deleted, and a role name or a group slug can no longer be taken twice at once. (#1183)
- **Two requests at the same moment can no longer make groups members of each other in a circle, or roles parents of each other in a circle, or make such a chain longer than the limit.** (#1183)
- **A role assigned twice at the same moment is one assignment**, so removing it once removes the role. (#1183)
- **Renaming a role keeps an extra organization role that is granted during the rename**, and does not bring back one that is removed. (#1183)
- **A member who is removed from an organization no longer keeps an extra role that was being granted.** The request answers `409` `not_a_member`. (#1183)
- **Restoring a group over one with a newer slug frees the newer slug.** (#1183)
- The limit on sign-in attempts per address stays on when a trusted proxy forwards an address that Hearth cannot read. (#1184)
- The sign-in, e-mail code, required TOTP set-up and registration pages, and the page of an expired mailed link, can be sent again after an error. (#1184)
- The overload page leads back to the page the user came from, and an overload no longer uses up the link of an outside sign-in to an account. (#1184)
- A mailed sign-in code works until the time in the mail (`email_code.ttl`). The sign-in ended after 5 minutes. (#1184)
- **A restore brings back direct user permissions, additional roles of organization members and peppered passwords.** Archives from before this version do not hold them; the restore says so. (#1185)
- **The user search finds names with the letter ÿ.** A search for "Louÿs" found nobody. (#1185)
- **Hearth no longer makes a new key when `hearth.keys` is missing or cut short** next to stored data. It refuses to start and changes nothing. (#1185)
- **A failed `hearth backup create` keeps the older archive** of the same name. (#1185)
- **`hearth serve` refuses a new data directory whose restore did not finish**, because realms can be missing. (#1185)
- **Two realms with similar names no longer overwrite each other in an archive.** (#1185)
- **A restore that runs while a role or a group is being deleted** leaves no assignment to it. (#1185)
- A step-down finishes while clients write to the cluster. A cancelled call no longer leaves the cluster without heartbeats. (#1186)
- Realm and client lookups answer `503` with `Retry-After` while a cluster node cannot serve reads or commit writes. They answered `500`, `404` or `401 invalid_client`. (#1186)
- A cluster member no longer retires because a single peer says that it was removed. (#1186)
- A cluster node with a key encryption key starts again after it stopped with many log entries still to apply. It ended at each start with "reads fenced (replication lag)". (#1186)
- A peer connection that stops answering is closed after 15 seconds, so a snapshot transfer no longer waits for minutes. (#1186)
- An operator in more than 50 groups, or with more than 50 roles or 100 permissions, can use the console again. Access tokens keep these limits. (#1189)
- The console lists every holder of `hearth.admin` as an administrator, also when the right comes from a group, another role or a direct permission. "Revoke" no longer reports success while the user keeps the right: it names what to take away first. (#1189)
- `POST /v1/{realm}/auth/magic-link` takes the realm's name or its ID. With the ID, as the SDKs send it, it answered `404`. (#1191)
- A user can remove an authenticator app after the realm took `totp` out of `mfa_methods`. (#1191)
- A page of the required-action flow leads to the next step when the flow does not ask for its own. (#1191)
- The web pages show the admin console's menu, and the dashboard its server-wide totals, configuration warnings and dropped realms, only to operators: accounts of the system realm with `hearth.admin`. (#1193)
- After a sign-in through a provider, the user returns to the app that asked for it. (#1196)
- The button of a SAML provider starts the sign-in. (#1196)
- A cancelled or failed sign-in at a provider shows a message on the login page. (#1196)
- Two first sign-ins of one person at the same moment no longer end in a server error. (#1196)
- `/healthz` and `/readyz` are not counted by the request limiter, so a busy address no longer makes a health probe fail with `429`. (#1199)
- **Cluster: nodes that need a new secret at the same moment now share one.** This covers the key that protects second factors, the DPoP nonce secret and the server's signing key. Before, one node could keep a secret that no other node knew: its users' second factors stopped working, or its tokens were refused elsewhere. (#1202)
- **Cluster: signing-key rotations on two nodes no longer lose a key.** Tokens signed between the two rotations stay valid for the grace period, RS256 ID tokens included. (#1202)
- **Cluster: two nodes that start for the first time without declared realms no longer collide on the `default` realm.** (#1202)
- A read no longer misses a record, or returns an older version of it, while the record is being written again. This applied to single reads, lists and counts. (#1203)
- A slow leaked-password service no longer keeps other people from signing in, and the time limit of 3 seconds covers the whole check. (#1204)
- A sign-up that is refused because the server is busy no longer counts against the sign-up limit of the email address. (#1204)
- The full-stack demo starts on a fresh clone and on a machine that has not built it before, and leaves nothing running when it is stopped during its start. (#1205)
- In the admin console, the browser checks the slug of a new organization and of a group before the form is sent. (#1205)
- `hearth_auth_attempts_total` and `hearth_active_sessions` count every sign-in and session. (#1206)
- The device page answers `503` during a cluster outage instead of "invalid code", and a code that was already approved no longer gives a server error. (#1206)
- A very long application name no longer pushes parts of the consent page, the device page and the lists of applications off the screen. (#1206)
- The recovery codes no longer overlap on the pages that set up an authenticator app. (#1206)
- An unverified address that already has an account no longer receives a verification link that does nothing. (#1208)
- A person whose account is created by a directory during the first sign-in no longer gets a second account. (#1208)
- `GET /admin/users/export` applies the filters `email`, `username`, `status` and `attr`, and answers `400` to any other query parameter. Before, it ignored them and returned all users. (#1208)
- The admin guide names the way to clear a user's attributes: `"clear_attributes": true`. An empty map changes nothing. (#1208)
- Registering an address whose account was deleted less than 90 days ago gives the same answer as any other address. No account is created. (#1208)
- A session that was extended a moment ago no longer ends as idle, also when another node extended it. (#1208)
- A cluster node no longer stops when more requests wait for a write at the same moment than it has threads. (#1208)
- A healthy leader no longer answers `503` to a part of the requests when more than 250 writes arrive at once. (#1208)
- `503 HEARTH_CLUSTER_UNAVAILABLE` now always means that the request wrote nothing. A request that wrote something before its node lost the cluster gets `503 HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`: read the object again before you repeat the request. (#1208)
- An operation whose audit event cannot be written because the cluster was lost answers `503` with the code that says whether something was written, not `500`. (#1208)
- A write that a new leader removed from the old leader's log is no longer sent a second time. (#1208)
- An audit event that cannot be written after its change was made is logged at `ERROR` with the action and the ID of the target. (#1208)
- `hearth config reload` works in the container image, and refuses a PID file that no running server holds. (#1209)
- A built-in role that `hearth.yaml` had changed gets its built-in permissions back at the next start. (#1209)
- A seed user that could not be created completely no longer blocks its address or stays without a password; the next start or reload creates it. (#1209)
- A connector that returns with another issuer no longer keeps the links of the earlier one. (#1209)
- A signed-in user who follows a link of an app that was switched off sees "unknown client", not a server error. (#1209)
- A very large password age that is already stored no longer breaks the sign-in. (#1209)
- A token refresh keeps the realm's `session_ttl`, and working in the browser counts as use for the idle limit. Page use is recorded at most once a minute, or once per tenth of the idle limit when that is shorter. (#1209)
- A required action works for a user without a password, in a browser with an old session, and after a sign-in from another site. (#1209)
- The rule against reused passwords works when a pepper is configured. (#1209)
- The registration and forgot-password pages can show the configured CAPTCHA. (#1209)
- Revoking a session answers with an error if one of its refresh tokens could not be ended (#1021). It answered with a success before. The session itself is ended in both cases, and the same request can be sent again. (#1209)
- Deleting a user deletes the stored records of the user's refresh tokens and delegations. The tokens themselves were already refused. (#1209)
- A password that is refused in the console or in the first setup no longer leaves an account that blocks the address, and the first setup can be repeated after its mail failed. (#1209)
- An authorization request that Hearth refuses when it issues the code, such as one with a `nonce` that was used already, goes back to the app with `error=invalid_request` instead of an error page. (#1209)
- The pages with a user's apps and delegations answer `503` when the list cannot be read, instead of showing no apps. (#1209)
- A refused `end_session` request no longer deletes the browser's cookies. (#1209)
- The server log and the audit log name the cause when a SAML provider refuses a sign-in or sends an encrypted assertion, and no longer blame the signature. (#1209)
- Cluster: a browser that signed in on one node is signed in on every node. A sign-in at an outside provider and a mailed sign-in code may also end on another node than the one that began them. (#1209)
- Cluster: a passkey can be added or used when the browser's answer reaches another node than the one that handed out the challenge. The same holds after a restart. The challenge is longer than before; clients pass it on unchanged. (#1209)
- Cluster: all nodes share the lock after wrong second-factor codes. Five wrong codes in a row lock the second factor for five minutes, however they are spread over the nodes, and every node names the same time until the lock ends. (#1209)
- Two changes at the same moment no longer undo each other. An application, webhook, protected resource, connector or consent that was archived, narrowed, deleted or revoked while another request changed it could come back as it was before. (#1209)
- Withdrawing an invitation and answering an approval request can be repeated after a storage error. Before, the invitation or the request could stay stuck. (#1209)
- Cluster: a refresh on a node that is a moment behind no longer signs the user out. (#1209)
- Cluster: nodes that start or reload together no longer create a new realm more than once, and `hearth.yaml` no longer counts as applied when a part of it failed. The leader tries again. (#1209)
- Cluster: audit events that several nodes record at the same time stay in one chain that verifies on every node. The leader writes the waiting events of a realm together, so sign-ins and refreshes in one realm no longer wait for one commit each. (#1209)
- Cluster: an empty node with the lowest ID no longer forms a cluster beside a node that holds data or a cluster that already runs. Nodes whose users differ no longer form a cluster. A node that holds data no longer joins a cluster that was not formed from the same data; it keeps its data, answers `/readyz` `503` and logs what to do. (#1209)
- Cluster: a member that lost its data directory no longer votes in, or joins, its old cluster under its old ID. Before, that could lose writes the cluster had acknowledged. (#1209)
- One realm with slow or hanging webhook receivers no longer holds back the webhooks of the other realms. (#1209)
- Magic link requests and SAML sign-ins take the same time however many are open, and SAML sign-ins are no longer refused above 10,000 open ones in a realm. (#1209)
- The cleanup removes expired magic links and abandoned sign-ins at outside providers. (#1209)
- `POST /admin/audit/verify` needs no memory for the size of the audit log, and the stored record of a used DPoP proof has a fixed size. (#1209)
- An archive cannot make a restore use more memory than its size justifies, and a crash during an online backup leaves no file behind. (#1209)
- Deleting a large realm does not load all its rows. `DELETE /admin/realms/{id}` finishes a delete that was interrupted after the realm record was removed. (#1209)
- Password hashing and checks reuse their working memory. Before, the memory that the server's allocator holds grew slowly under constant load. The server now keeps up to `security.password.kdf.max_in_flight` + `admin_max_in_flight` buffers of `auth.password_memory_cost` KiB (6 × 19 MiB with the defaults on 4 cores), so its memory does not fall back after a burst of sign-ins. (#1007)
- The server's allocator uses one memory arena for each core, not four, so the memory that it holds in addition to the live data is smaller. To get the old number back, set `_RJEM_MALLOC_CONF=narenas_ratio:4`. (#1007)
- `hearth migrate` can run again after it was interrupted. The realm stays suspended until the import is complete: to unsuspend it before answers `409` with `HEARTH_REALM_IMPORT_UNFINISHED` and names the ways on. (#1209)
- The audit export in the console holds every matching event. Before, it stopped at the 10,000 oldest, and the buttons on the page at the 50 oldest, without a sign in the file. **If you archived such exports, or deleted a realm after one, check whether they hold all events.** (#1209)
- The organization page of the console shows all members and invitations, page by page, with the right totals. Before, both lists ended at 100 entries. (#1209)
- The CSV import in the console names every row it did not import and why, reads quoted values, and no longer imports a row whose role does not exist or could be one of two. A file dropped on the page is uploaded. It also works for administrators. (#1209)
- The bulk actions on the user list say how many users they changed, and why the others failed. (#1209)
- Admin console: saving an edit page (user, organization, group, role, application or webhook) that was opened before somebody else changed the same record no longer undoes that change, for example no longer makes a disabled user active again. The console now saves nothing and asks to open the page again. (#1209)
- In a realm with a required user attribute, a valid invitation is no longer called expired, and registration says why it cannot go on: the page asks the person to turn to the administrator. The attribute cannot be entered on these pages yet. (#1209)
- The console shows the message of an action once, on the page that it belongs to: for groups, applications, roles, bulk actions on users and a test email. "Revoke" on an invitation says whether it worked, and "Send invite", "Resend" and "Revoke" return to the same page of the list. (#1209)
- The user page in the console reports a failed action as a failure, and says what failed. Removing MFA, a session or a passkey was reported as done even when it failed. (#1209)
- "Add attribute" on the forms for users and organizations adds one row, not two. (#1209)
- Form fields for declared attributes, the CSV import and the member list have names for screen readers. Red buttons and the disabled buttons of an application from `hearth.yaml` have enough contrast. (#1209)
- The reference for `grant_types` shows the full name of the device grant. (#1209)
- `hearth migrate rotate-pepper` counts the passwords of each pepper version. Before, it always reported 0 passwords and a complete rotation. Run it again before you remove the previous pepper. (#1211)
- Changes of applications, sessions, organizations, required actions, users, realms, agent access tokens and cross-realm trust through the REST admin API name the administrator in the audit log instead of `system`. (#1211)
- A provider sign-in into a suspended realm creates no account or link, and a refused one no longer writes `federation_login_completed`. (#1211)
- `hearth backup create` fails when it cannot read an identity provider, instead of leaving it out of the archive. (#1211)
- A user from `seed_users` whose address was changed is no longer created a second time under the old address. (#1211)
- Cluster mode: a sign-in again in the same browser ends the old session also when the request reaches a node that has not seen the old session yet. (#1211)
- Cluster mode: a node that was killed while it created `raft.db` starts again. A node whose `hearth.keys` was lost says so when it refuses to start. (#1211)
- `hearth backup restore` and `POST /admin/backup/restore` accept archives that 4.18.7 and earlier releases signed. A field that was added to a signed manifest is refused, also one that this release does not know. (#1212)
- `hearth backup restore --dry-run`, `hearth rbac orphans list` and `hearth rbac orphans purge --dry-run` no longer create a store, and no longer wrap the keys of an existing one when `HEARTH_KEK` is set. (#1212)
- `hearth backup restore` warns that replaced passwords and secrets, and deleted or disabled users, applications and agents, come back as they were when the archive was made. (#1212)
- A compaction on an almost full disk no longer uses the space that is reserved for sign-outs, revocations and deletions. It is left out when its copy does not fit. (#1212)
- Audit retention on an almost full disk uses about a quarter of the disk reserve at most, so that a compaction can still run after it. (#1212)
- A new entry in `seed_users` of a realm that is suspended when the file is applied is skipped with a warning, and the file counts as applied. After the realm is unsuspended, the next reload or start of a single server creates the user; in a cluster, run `hearth config reload` on the leader. (#1212)
- An expired invitation no longer blocks a new one for the same address. (#1212)
- Deleting a user also deletes the sign-in, password, verification and address-change links that were mailed to the user. (#1212)
- In a cluster, the cleanup of one node no longer deletes counters of failed attempts that another node still needs. (#1212)
- The page after "Regenerate codes" shows the new recovery codes with a working download. (#1212)
- The password mail that the console sends to an operator links to the console's page for a new password. (#1212)
- A user who registers from an app's sign-in page gets back to the app after the confirmation, when they open the link in the same browser. (#1212)
- An imported bcrypt password of 72 bytes or more keeps its hash after a sign-in. (#1212)
- Registration, password reset, the account page and the forced password change say when a password is refused because it appears in a known data leak; the account page also says when it was used before. (#1212)
- The abuse page of the console no longer advises a setting that stops the server from starting, and names `security.cidr_policy` for blocking an address. (#1212)
- The webhook guide's sample receivers answer `401` to a request with a missing or malformed signature. If you copied one of the samples, take the new one. (#1212)
- TypeScript SDK: the React hooks (`useHasPermission` and the others) no longer show the answer of the old client for one render when `HearthProvider` gets another client. (#1212)
- A backup of an archived realm whose restore had not finished keeps that the realm was suspended. Before, the realm could come back active.
- Cluster: a large import or restore no longer makes all nodes refuse requests when the link between the nodes is slow (seen at about 60 Mbit/s). The user-search index is now sent between nodes in writes of at most 256 KiB.
- Cluster: a change that a node forwards to a leader directly after an election no longer waits for up to 12 seconds and fails with 503. It is sent to the same leader again.
- Cluster: a node that has fallen behind catches up over a slow link (seen at about 60 Mbit/s). Before, the changes it missed were sent again and again in one large message that never arrived in time. After the loss of a leader, the two remaining nodes of a three-node cluster could refuse requests until the third came back.

### Security

- **Breaking:** **a delegated token no longer counts as the user's own sign-in.** The JSON authorize routes, the consent endpoints and the passkey endpoints refuse a token from a token exchange with `403`. The JSON authorize routes also refuse more scope and another organization than the bearer token has, and answer a token that was issued for a `resource` with `401`. (#1168)
- **Breaking:** **an access token requested for a `resource` works at that API only.** Its `aud` no longer includes Hearth's own audience, so the admin API, SCIM, UserInfo and the account endpoints answer it with `401`. A client that needs both asks for two tokens. APIs that verify tokens locally must expect their own resource URI in `aud`. An API that asks Hearth about such a token must be the `introspection_client` of that resource. (#1168)
- **TypeScript, Python and Go SDKs, breaking:** local verification accepts only an access token, one whose header `typ` is `at+jwt`. Hearth sends this header from v5.0.0, so upgrade the server before the SDKs. (#1170)
- **Breaking:** An administrator without `hearth.admin` can no longer give roles, permissions, extra organization roles or group memberships to somebody who holds an admin permission the caller lacks, or change the slug of a group that holds such a user. The routes answer `403`. **Upgrade:** let an administrator with `hearth.admin` make these changes. (#1182)
- **Breaking:** SCIM `POST`, `PUT` and `PATCH /Groups` answer `403` when they would add such a user to an organization. The SCIM provisioning token holds no admin permission, so it cannot add any administrator. **Upgrade:** add administrators to organizations through the admin API or the console. (#1182)
- **Breaking:** `PATCH /admin/roles/{id}` answers `403` when it would take a holder who outranks the caller over a token limit (100 permissions, 50 roles). (#1182)
- **Breaking:** `GET /admin/users/{id}/sessions` answers `403` when the user outranks the caller. (#1182)
- **Breaking:** An administrator of the system realm can no longer delete or disable their own account, or take away their own `hearth.admin`. `PATCH` and `DELETE /admin/users/{id}` and the disable operation of `POST /admin/users/bulk` answer `409` with the error `own_account`. In the system realm, SCIM `DELETE`, and `PUT` or `PATCH` with `active` false, answer `409` for the caller's own account. **Upgrade:** let another administrator with `hearth.admin` make the change. (#1189)
- **Breaking:** `GET /admin/users/{id}/consents` answers `403` when the user holds an admin permission the caller lacks. (#1189)
- **Breaking:** when SCIM, the admin API or the console takes an account whose address was never verified out of waiting for the first time, every sign-in method set before is removed. The person sets a new password with "forgot password" or a mail that an administrator sends. (#1190)
- **Breaking:** the mail of a self-registration activates with one click only in the browser that registered. Elsewhere the page asks for the password from the registration or a new one. A new password removes the earlier password, second factors, passkeys, provider links, sessions and mailed links. (#1208)
- **Breaking:** linking a provider to an existing account needs the strongest proof the account has. A user with an authenticator app or a passkey signs in with it, or uses it on the page. An account with only a password asks for the password, also after a sign-in by a mailed link. (#1208)
- **Breaking:** the setup page closes for good once the first administrator exists, on every node of a cluster. Two submits at the same moment make one administrator, a token that is left on another node no longer works, and a restart no longer opens setup again, also not after the only administrator was deleted. Keep at least two administrators; `hearth admin create` on the host makes a new one when none is left. (#1209)
- **TypeScript SDK: every request helper uses one token check.** `hearthFastifyHook` ends a refused request itself, also when the client hangs up early; `getHearthClaims` follows the client's `expectedMode`; and `requiredRole` uses the live roles in introspection mode. **Breaking:** (#1136)
  - `hearthFastifyHook` takes Fastify's `done` callback and returns nothing: pass it to `addHook`, and do not `await` it.
  - `requirePermission` and the helpers check the audience in every mode. When `token.audience` in `hearth.yaml` is not `hearth`, or your clients name a `resource`, set the client's `audience` to that value; without it, `requirePermission` returns `false` and the helpers answer `401`, in introspection and decision mode too. A string that is not a JWT is refused.
  - A token whose header names no `kid` is refused.
  - An introspection answer without `mode` is refused, and only the boolean `true` counts as active.
  - An empty or `undefined` guard, and `required: false` with a guard, throw `ConfigurationError`. Decision mode needs `requiredPermission`.
  - A token sent to a route with `required: false` must be valid.
  - An issuer that cannot be reached gives `503` instead of `401`.
- **Go SDK:** the `net/http` middleware checks the audience of a token in every authorization mode. **Breaking:** when `token.audience` in `hearth.yaml` is not `hearth`, or your clients name a `resource`, set `WithAudience` to that value; without it, introspection and decision mode now answer `401`. A signing key that Hearth withdraws stops working without a restart, a token without a `kid` is refused, and the gin middleware stops the handler chain itself after a custom unauthorized handler. (#1139)
- An answer at the callback address of another provider is refused, and a callback that arrives as a POST checks the `iss` parameter, as a GET does. (#1162)
- A SAML sign-in finishes only in the browser that began it, as sign-in through an OIDC provider already does. SAML sign-in now needs HTTPS (or `localhost` in development), because the cookie that proves it is `Secure`. (#1162)
- A role that takes a name another role had is given to nobody through that name. (#1163)
- The audit events of an exchanged authorization code and of an approved or refused device login held the code itself. They now hold a short hash of it. Events that are already stored are not changed. (#1164)
- `/end_session` accepts only an ID token as `id_token_hint`. (#1168)
- **A refresh no longer brings an ended session back.** When a session was revoked on another cluster node, or ended by a realm suspension or a user deletion, while one of its refreshes was under way, the refresh could make it live again. The refresh now answers `400` `invalid_grant` (before: `404` in some cases) and the session stays ended. (#1169)
- **A password change or reset counts only for the password it checked.** Two changes at the same moment no longer both succeed. (#1169)
- **A removed or replaced password, passkey or authenticator app stays that way**, also when a sign-in was under way. (#1169)
- **Deleting a user also deletes a password, passkey or authenticator app that is stored during the deletion.** A password change that is refused is no longer recorded in the audit log as a change. (#1169)
- **The limits on sessions per user and on mailed sign-in codes hold for requests that arrive at the same moment**, on all nodes of a cluster. (#1169)
- **Python SDK:** the FastAPI dependency follows its `mode`, the Django middleware checks every Bearer token, and `audience`, `organization_id` and `resource` apply in every mode. A signing key that Hearth withdraws stops working without a restart, and a token without a `kid` is refused. A slow key download ends with the client's `timeout`. (#1170)
- **Python and Go SDKs:** a token without an `exp` claim is refused. (#1170)
- **Python and TypeScript SDKs:** roles, permissions and groups count only as lists. (#1170)
- **SDKs:** the TypeScript, Python and Go SDKs refuse a DPoP-bound access token with `401` in every mode, because they do not check DPoP proofs yet. Turn on `dpop_bound_access_tokens` only for a client whose tokens go to Hearth itself, or to an API that checks the proof on its own. (#1170)
- **TypeScript, Python and Go SDKs:** admin calls refuse an empty id, `.` and `..` (`ConfigurationError`, in Python `ValueError`) before they send a request. (#1170)
- **TypeScript, Python and Go SDKs:** tokens that name an unknown signing key cause at most one download of the realm's keys per 10 seconds. (#1170)
- **Go SDK:** claim names are read exactly, letter case included. (#1170)
- **TypeScript SDK:** scopes come only from the `scope` claim, and `authorize()` sends an empty `organizationId` or `resource` instead of leaving it out. (#1170)
- An authorization code is refused when its redirect address was removed from the application, or when the application was switched off after the code was issued. (#1175)
- When a provider sign-in proves the address of an account that was never verified, the password, sessions and all other sign-in methods set before are removed, and links mailed before stop working. (#1176)
- Each server limits the mails that provider sign-ins send to one address: in each realm, three an hour to an address that the provider confirms, and three an hour to one that it does not. (#1176)
- **Cutting off access takes effect at once and everywhere.** A token whose session, user, realm or application was ended is refused by bearer authentication, `/userinfo`, introspection, the permission decision, the tool check and token exchange alike. (#1179)
- **Disabling a user, changing a password, removing or replacing a second factor and ending all sessions also end what was started before**: authorization codes, device approvals, sign-in links, password links, and sign-ins that wait for a second factor or a required action. (#1179)
- **Archiving or deleting an application, or withdrawing the consent for it, ends its sessions, refresh tokens and unused codes.** An application that is made active again does not get them back. (#1179)
- **Removing a member from an organization deletes the roles and permissions that the user held in it.** They do not come back with a new membership. (#1179)
- **A refresh is refused with `invalid_grant` while the user is not active or has a pending required action.** After the action is done, the same refresh token works. (#1179)
- A change of sign-in methods needs the strongest proof that the user has. A user who has no password, TOTP or passkey must have signed in within the last 5 minutes. A new app or device token does not count as a new sign-in. (#1181)
- Passkey sign-in over the API applies the same checks to the user and the realm as the sign-in page. (#1181)
- Device approval and the authorization endpoint apply an application's `mfa_required` to users who hold no second factor, by offering set-up. A passkey that the realm no longer offers does not satisfy MFA. (#1181)
- A role or permission that was removed from `hearth.yaml` counts in full when an administrator without `hearth.admin` gives the role to somebody or makes it a parent. (#1182)
- Each refusal by a network list leaves a `login_failed` audit event with the reason `network_policy`. These events have a limit of their own, so they do not displace records of failed sign-ins. (#1184)
- Hearth no longer accepts compressed answers from webhook receivers and identity providers. (#1187)
- Mailed links that were ended stay ended on every node, and a verification or magic link works only for the address it was sent to. (#1190)
- Wrong e-mail codes at set-up count towards the lock of the second factor. At sign-in and at set-up an attempt counts before the code is checked. (#1191)
- Passkey challenges that wait for an answer are no longer kept in the memory of the server, so they cannot fill it. (#1191, #1209)
- A connection whose client makes no progress is closed, over HTTP/2 as well as HTTP/1.1, and an unfinished JSON body on the backup routes ends after `operational.request_timeout_secs`. One client can no longer hold connections open without using them. (#1199)
- A call to another server (webhook, identity provider, leaked-password check, CAPTCHA, email API, back-channel logout) ends at its time limit even when the answer trickles in, and an answer above 1 MiB is refused. (#1204)
- The limit on password hashes that run at once also holds for clients that close their connection early. (#1204)
- `hearth migrate keycloak` and `hearth migrate auth0` keep the restrictions of the source: **the imported realm requires MFA**, an unverified address has to be verified, required actions and authenticator apps come along, and applications are third party unless an Auth0 bundle marks them as first party. Set `auth.mfa_required: false` on the realm for the old behaviour. (#1207)
- Deleting a user also deletes the permissions that were given directly to that user. (#1207)
- **One client address can hold at most 16 MiB of unfinished request bodies in the admin API and the console.** Hearth waits for the first MiB of a body before the request takes one of the places for running writes. Above the limit it answers `503` with `Retry-After` at once, only for that address. Large uploads (CSV import, SAML, restore) work as before. (#1208)
- When two administrators of the system realm remove each other at the same moment, one of them stays, also when the requests reach two nodes of a cluster. The admin API and SCIM answer the other one `403`, the console shows the reason. When other removals keep coming at the same moment, the answer can be `409`: send the request again. In a cluster this holds once every node runs this version. (#1208)
- A tool deny (`tool.<name>.deny`, `toolgroup.<name>.deny`) removes the tools that it covers from every new token, and from introspection, the effective-permissions endpoints and the console pages, not only from the tool decision. A deny holds however the token was obtained. (#1209)
- `POST /v1/tools/invoke` refuses a call at once when the user got a deny or lost the role after the token was issued. An API that reads the `permissions` claim itself sees the change only in the next token, so after at most one access token lifetime. (#1209)
- The suspension, revocation or deletion of an agent ends every token that it holds, on every node, and a reactivation does not bring them back. A token exchange refuses an actor token that is revoked. (#1209)
- A member removed from an organization over SCIM no longer keeps roles and permissions there. **If you remove members over SCIM, check the role assignments and permissions in your organizations for users who are no longer members.** (#1209)
- Console pages no longer show text that comes from their address. (#1209)
- The consent page, in the browser and for a device, shows the permissions of each scope with its tools, the information the application receives and the organization. When Hearth asks again, it marks what is new. Before, a scope that allows more than earlier was called "Previously granted". (#1209)
- A signed client assertion works once, whether it authenticates a client or is used as a `jwt-bearer` grant, and a used DPoP proof stays refused for as long as it could be valid. (#1209)
- No token is issued when the realm's signing key or claim settings cannot be read, and a key that was ended by an emergency rotation is no longer accepted from the cache. (#1209)
- A suspended realm starts no device sign-in and replaces no client secret. (#1209)
- The lockout for wrong device codes covers every step of the approval. (#1209)
- OAuth endpoints and the admin API send `Cache-Control: no-store`. (#1209)
- The entries of the Raft log (`raft.db`) are encrypted on the disk. The first start after the upgrade writes the file again and needs as much free space as the file has. Copies of the data directory made before the upgrade still hold clear text: see "The Raft log on the disk" in the clustering guide. (#1211)
- The client secret and Apple private key of an identity provider and the signing secret of a webhook are wrapped under `HEARTH_KEK` in the store, like the signing keys. The first start after the upgrade wraps the existing ones, and a `HEARTH_KEK` rotation covers them. (#1211)
- The secret of an approval webhook from an earlier version is removed from the realm's stored settings. (#1211)
- Linking an outside sign-in, adding an authenticator app and adding a passkey must be started again when all sessions of the user were ended, or the password was changed, after they were started. (#1211)
- The Python SDK asks for dependency versions without known holes. (#1211)
- A suspended realm that leaves `hearth.yaml` and comes back is still suspended. A realm that was archived before the upgrade still comes back active: check it when you put it back into the file. (#1212)
- A rotation of `HEARTH_MASTER_KEY` now makes a new storage key and writes the files of the store again under it. The old master key opens nothing that is written afterwards. This needs the free disk space of one full compaction. (#1212)
- On an almost full disk, every node of a cluster learns of an ended session or a suspended realm, also when the first attempt to tell it failed. (#1212)
- A revoked delegation stays revoked until the token it was made from expires. (#1212)
- A token that was revoked stays revoked when the server started with a clock that was ahead and the clock is then corrected. (#1212)
- The lockout counts a password guess before the password is checked. Many sign-ins of one user in the same moment, more than `max_failed_logins`, can get "too many attempts" until the first ones are done. (#1212)
- The lockout counters of operators (the system realm) survive a restart. (#1212)
- A sign-in, a mailed link and the linking of a provider account fail when the realm's settings cannot be read. (#1212)
- Two session cookies in one request count as none, as was already so for the CSRF cookie. (#1212)
- An administrator who loses an admin permission is refused at the next admin call, not when the access token ends (15 minutes by default, 60 at most). This holds for the admin API, SCIM and `POST /register` with an admin token, the approval decisions of an agent administrator, and tokens from `hearth admin token`. The person stays signed in to other apps. When Hearth cannot read the caller's permissions, these calls answer `503`.

## [4.18.7] — 2026-12-23

### Security
- **SAML sign-in reads the user's identity only from the signed part of the response.** What the
  signature check verifies and what Hearth reads as the user are now the same bytes, and a
  signature block with comments or unexpected elements is refused. Everyone who uses SAML sign-in
  should upgrade (#1147).
- The SAML reader caps the namespace declarations in a response (#1147).

### Fixed
- **SAML responses in the form that Okta and Keycloak send are accepted**: a `PrefixList` on
  exclusive canonicalization, any prefix for the signature, and an attribute that occurs more than
  once. An attribute that `attribute_map` maps to a user field must still occur once (#1147).
- A SAML certificate whose BEGIN and END lines are out of order is refused as invalid. Before, it
  caused a panic (#1147).

## [4.18.6] — 2026-12-18

### Fixed
- **Very long lockout, window and cooldown values no longer wrap**: a
  `security.rate_limiting.login_per_account.lockout_seconds`,
  `security.rate_limiting.login_per_ip.window_seconds` or `security.slug_cooldown_days` value too
  large to hold in microseconds now means the longest possible duration. Before, it wrapped to a
  negative duration, so the lockout, the window or the slug reservation had no effect (#1017).
- **`email_otp_max_attempts` no longer wraps**: a `PATCH /admin/realms/{id}/config` value above
  4294967295 for `email_otp_max_attempts` is now stored as 4294967295. Before, it wrapped to a
  small number (4294967297 became 1) (#1017).

### Security
- **PHP SDK: symfony/serializer 7.4.27** (CVE-2026-149609, CVE-2026-149611, CVE-2026-149613,
  CVE-2026-149614, CVE-2026-149615, CVE-2026-149636, CVE-2026-151725): the SDK now requires
  `symfony/serializer` `^6.4.53 || ^7.4.27` (was `^6.4.51 || ^7.4.24`), so Composer no longer
  installs a release where overlapping CSV headers or crafted payloads exhaust memory or CPU,
  `XmlEncoder` lets libxml process a document type before it refuses it, `UploadedFile` objects
  are still built from request data, or groups declared on an interface leak to other classes.
  The lockfile moves from 7.4.24 to 7.4.27. Run `composer update symfony/serializer` in apps
  that use the SDK.

## [4.18.4] — 2026-12-12

### Security
- **lettre 0.11.26** (RUSTSEC-2026-0665 to RUSTSEC-2026-0669): the SMTP email library moves from
  0.11.24, and its dependency email-encoding from 0.4.3 to 0.4.4. The one on Hearth's path is
  RUSTSEC-2026-0666: lettre converted the line endings of an email body in quadratic time, so a
  very long body cost CPU. Hearth does not compile in `FileTransport` (RUSTSEC-2026-0665), does not
  run on wasm (RUSTSEC-2026-0667), adds no custom header names (RUSTSEC-2026-0668), and passes no
  outside text to SMTP commands such as `VRFY` or to a custom `hello_name` (RUSTSEC-2026-0669).
- **Group-member add now enforces the privilege-grant ceiling.** Adding a member to an RBAC
  group confers that group's roles on the member. A realm admin that does not hold `hearth.admin`
  can no longer add a member to a group that grants a permission the admin does not itself hold,
  including a permission the group inherits from a group it belongs to (REST
  `POST /admin/groups/{id}/members`). This matches the ceiling already applied to role assignment
  and to group-member removal. A `hearth.admin` superuser is unaffected.
- **Realm-wide session invalidation is now superuser-only.** `POST /admin/realms/{id}/sv-bump-all`
  invalidates every session in the realm at once. It now requires `hearth.admin`, which matches its
  documented contract. Before, a realm admin that holds only `hearth.realm.admin` could force a
  logout of every session in the realm, including other admins' and the realm owner's. The
  single-session bump path is unchanged.

## [4.18.3] — 2026-12-11

Maintenance release: internal refactors only, no operator-visible changes.

## [4.18.2] — 2026-12-09

### Security
- **serde_json 1.0.157** (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659): the lockfiles
  move from serde_json 1.0.151. The one that affects Hearth is RUSTSEC-2026-0650: with
  serde_json's `raw_value` feature on, a crafted JSON document can get past the nesting limit of
  128 and overflow the stack, which stops the process. axum turns that feature on, and Hearth
  parses some request bodies as generic JSON. Hearth's code does not use `RawValue`
  (RUSTSEC-2026-0649) or deserialize maps with `bool` keys (RUSTSEC-2026-0659).
- **Go SDK: golang.org/x/net 0.64.0** (CVE-2026-97047, CVE-2026-97044): the Go SDK and the Go
  examples move from x/net 0.62.0. CVE-2026-97047: the HTTP/2 server in `x/net/http2` removes
  duplicate names from a response's `Trailer` header in quadratic time, which costs CPU. The
  SDK's Gin adapter (`hearth/gin`) imports Gin, which imports `x/net/http2`. CVE-2026-97044 has
  no public description yet. x/crypto, x/sys and x/text each move one minor version, because
  x/net 0.64.0 requires them. An app gets the new minimum when it updates the SDK; to update
  sooner, run `go get golang.org/x/net@v0.64.0`.

## [4.18.0] — 2026-12-02

### Added
- **Cluster mode: membership changes are audited** (#942). The leader writes one system-realm
  audit event for each change that commits: `cluster_member_added`, `cluster_member_promoted`,
  `cluster_member_removed` or `cluster_member_replaced`. The actor is the operator's user ID,
  also when a follower took the call. The resource is the node, and the metadata holds the
  node IDs, an added node's address and the log index. When a leader stops during a change and
  the next leader finishes it (the call answered `HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN`),
  the next leader writes the event, with `system` as the actor and the voter set it committed
  in `voters`.
- **Cluster mode: `hearth cluster members` CLI** (OpenSpec change `cluster-membership-changes`,
  task 3.7; #942). `list`, `add`, `promote`, `remove` and `replace` call the
  `/admin/cluster/members` routes of the member at `--url`. Each reads a system-realm
  `hearth.admin` token from the environment variable that `--token-env` names and never prints
  it; `--ca-cert` trusts the CA of the members' HTTPS certificates. `--url` must be `https://`,
  or `http://` on the same host. `replace --dead <id> --new <id> --address <host:port>` adds the
  new node as a learner unless it is one, waits up to `--wait` (default `10m`) while the leader
  answers that it has not caught up, printing its lag every 5 s, and then replaces the dead
  voter. `promote` waits the same way. `add`, and the add step of `replace`, send the add again
  every 5 s for up to `--add-wait` (default `5m`) while it answers `503`
  `HEARTH_CLUSTER_UNAVAILABLE`: before an add, a leader whose Raft log was never purged builds a
  snapshot, which on a large store takes longer than the add's bound
  (`cluster.write_timeout_ms`). A refusal prints its code and message and exits `1`; an
  unknown outcome says so, names the `list` command to run, and exits `3`; a local error (no
  token, a bad `--url` or `--ca-cert`) exits `2`.

### Fixed
- **Cluster mode: a node that is behind accepts a leader its old membership lacks** (#988).
  Once a node that replaced a voter became the leader, every node it added installed a snapshot
  older than that leader, then refused all its replication with `NOT_A_MEMBER`. The add never
  caught up, and each promote or replace answered `409` `HEARTH_CLUSTER_LEARNER_NOT_READY`
  (`not_caught_up`) until leadership moved. A follower that missed the entry that added its
  leader refused it the same way. A node now serves `AppendEntries`, snapshot chunks and vote
  requests whatever membership it holds; the certificate, node ID, cluster ID and `REMOVED`
  checks still apply. `NOT_A_MEMBER` now refuses only a forwarded write, a forwarded membership
  call or a promotion preflight from a node outside the membership.
- **Cluster mode: a node elected leader during its start-up no longer exits** (#983). A node
  started with `cluster.join_existing` that a replace or promote made a voter could win an
  election while it still applied its log backlog. Its reads were fenced, and it exited with
  code 1 and `cluster unavailable (replication lag)`. It now waits until it has applied the
  system realm and its reads are served, then starts. A restarted voter elected while it
  still applies entries waits the same way, within the 120 s start-up window. While a node
  waits, it logs why at most once every 30 s. Other read errors still stop start-up.
- **Cluster mode: a node that catches up no longer exits at start-up on a fenced read** (#991).
  A learner that still applied its log backlog, or a restarted node far behind, could open its
  start-up window on one served read and have the next read fenced for replication lag: the
  backlog grows and shrinks as entries arrive. The node exited with code 1 and `cluster
  unavailable (replication lag)`, and did not start again. Now a start-up read that this fence
  refuses makes the node wait in its start-up window again and read again, logging why at most
  once every 30 s. A joining node waits with no deadline, as before; any other node still stops
  120 s after its start-up began, with an error that names its log backlog. Other read errors
  still stop start-up.
- **Cluster mode: a node stopped during a Raft snapshot install starts again on its own**
  (#982). Before, every start of such a node exited with `torn Raft snapshot restore detected:
  marker file '…/SNAPSHOT_RESTORE_IN_PROGRESS'`, and the documented recovery (delete the marker)
  was refused too once the log was purged, so the node needed a new data directory. Since every
  learner add installs a snapshot, a `kill -9` or crash during an add hit this. Now the node
  finishes the install at start-up from the snapshot file it received, then catches up from the
  leader; its Raft vote and log are not touched. It still refuses to start, with the reason, if
  that file is gone or damaged, or if it is started without its `cluster:` configuration. Do
  not delete the marker file; see "Torn Raft snapshot restore" in the disaster-recovery guide.

## [4.17.0] — 2026-11-30

### Added
- **Cluster mode: a removed node goes inert and says so** (OpenSpec change
  `cluster-membership-changes`, task 2.9; #942). When a node learns it was removed from its
  cluster (a peer refuses it with `REMOVED`, or it applies a membership without its retired ID),
  it stops voting and campaigning, records that in `raft.db`, and logs at `ERROR` that it must
  be decommissioned. `/readyz` answers `503` with `"cluster": "removed"`. The node stays
  removed after a restart. Do not reuse its data directory under any node ID.
  A removed learner never campaigns, so a node that hears nothing from its leader for two
  election timeouts (6 s) asks its last known leader, at most once per 6 s and never while the
  leader replicates to it; the leader's `REMOVED` answer tells it (task 3.10).
- **Cluster mode: online membership changes over the admin API** (OpenSpec change
  `cluster-membership-changes`, tasks 3.1-3.3 and 3.8; #942). Five routes change the members of
  a running cluster without a restart. Each needs a `hearth.admin` token of the system realm.
  - `GET /admin/cluster/members` lists the voters and learners, with each member's address,
    matched log index, lag and last contact, the retired node IDs, and `peers_drift`.
  - `POST /admin/cluster/members` with `{"node_id", "address"}` adds a learner and answers
    `202` with its member record.
  - `POST /admin/cluster/members/{node_id}/promote` makes a caught-up learner a voter.
  - `DELETE /admin/cluster/members/{node_id}` removes a member and retires its node ID for good.
  - `POST /admin/cluster/members/{node_id}/replace` with `{"new_node_id"}` replaces a voter by a
    caught-up learner in one change.

  Promote, remove and replace answer `200` with the membership after the change. A repeated
  call answers as the first did. A follower forwards each call to the leader. A refused change
  answers `409` with a stable code: `HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS`,
  `HEARTH_CLUSTER_TOO_FEW_VOTERS`, `HEARTH_CLUSTER_NO_QUORUM_AFTER_CHANGE`,
  `HEARTH_CLUSTER_NODE_ID_USED`, `HEARTH_CLUSTER_ADDRESS_IN_USE`,
  `HEARTH_CLUSTER_LEARNER_NOT_READY` (with a `reason`), `HEARTH_CLUSTER_TARGET_IS_LEADER` or
  `HEARTH_CLUSTER_WRONG_ROLE`. `503` with `HEARTH_CLUSTER_UNAVAILABLE` means nothing changed;
  `503` with `HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN` means the change was proposed: read the
  members before a retry. A request body over 1 KiB answers `413`. On a single node each route
  answers `503`. The routes are in the OpenAPI spec and the generated SDK admin clients.
  Before an add, a leader whose Raft log was never purged takes a snapshot and purges its log up
  to it, so a node added with an empty data directory also gets the rows a seeded or restored
  store held before the log began (task 3.11); if the snapshot is not ready within
  `cluster.write_timeout_ms`, the add answers `503` `HEARTH_CLUSTER_UNAVAILABLE`: retry it.
- **Cluster mode: `cluster.join_existing`** (OpenSpec change `cluster-membership-changes`,
  task 3.4; #942). Set it to `true` on a new node that joins a running cluster. The node never
  initialises a cluster, also when it has the lowest node ID, and does not read
  `cluster.peers`. `POST /admin/cluster/bootstrap` answers `409` on it. `hearth serve` waits
  for a member to add it with no start-up deadline (a cold cluster still gives up after
  120 s), also on a copy of the seeded store the members started from, and until then logs the
  `hearth cluster members add` command that adds it every 30 s.
  `hearth config validate` warns when `cluster.peers` is set too. The key has no effect once
  the node has joined.
- **Cluster mode: `peers_drift` on `GET /admin/cluster/status` and `GET /admin/cluster/members`**
  (task 3.6; #942). `cluster.peers` seeds a new cluster's first membership only; restarts take
  the membership from `raft.db`. A voter whose `cluster.peers` names other voters than the
  cluster has logs one `WARN` naming both sets, at start and after each membership change it
  applies, and reports `"peers_drift": true`. Update `cluster.peers` on every node after a
  membership change, so a cold re-bootstrap from a backup uses the current voters.

### Changed
- **Cluster mode: `/readyz` answers `503` with `"cluster": "learner"` on a learner** (task 3.5;
  #942). A node added as a learner, or one with `cluster.join_existing` that is not a voter
  yet, is not ready until it is promoted, so a load balancer keeps it out. It still replicates.

### Fixed
- **Cluster mode: a new node could fail to start** (#961). A node that joined a cluster could
  forward its first start-up write to the leader before it held the cluster ID. The leader
  refused the write (`WRONG_CLUSTER`) and the node's start-up stopped with an error. The node
  now waits until it holds the cluster ID before it forwards a write. The leader still refuses
  a forwarded write without the cluster ID.
- **Cluster mode: a new node could hold the leader's log but never get the cluster ID** (#966).
  A new node adopts the cluster ID from its first leader. If that write to `raft.db` failed, or
  the leader gave up on the request first (it waits one heartbeat, 250 ms), the node never
  adopted the ID: writes sent to it failed, and the other nodes refused its votes. Such a node
  now adopts the ID from the leader's next request that its Raft accepts, and a leader that gives
  up on a request no longer stops the adoption. The node still writes the ID to `raft.db` before
  it answers the leader. A cluster that an older release formed has no cluster ID and is not
  affected.

## [4.16.0] — 2026-11-29

### Changed
- **Breaking (cluster mode): peers prove their node ID and cluster ID** (OpenSpec change
  `cluster-membership-changes`, phase 1; #652). Each peer certificate must name its node's
  `cluster.node_id` in a URI SAN, `urn:hearth:node:<id>` (decimal, no sign or leading zero),
  besides the address its peers dial.
  **Re-issue every peer certificate before you upgrade**; the `openssl` recipe in
  `docs/guides/clustering.md` shows the SAN. A node now refuses a peer whose certificate names
  no node ID or another one (`CERTIFICATE_MISMATCH`, on both ends of the connection), an RPC
  meant for another node ID (`WRONG_NODE`), from another cluster (`WRONG_CLUSTER`) or from a
  node outside its membership (`NOT_A_MEMBER`). Before, any certificate the cluster CA signed
  could claim to be any node, and a node restarted on an empty data directory could start its
  own cluster and disturb the real one. The node that initialises a cluster generates a random
  cluster ID and keeps it in `raft.db`, and every other node adopts it from its first leader.
  Nodes of this release and older ones cannot form one cluster: upgrade every node together.
  A cluster that an older release initialised has no cluster ID and keeps working without that
  check; rebuild it from a backup to get one. Single-node mode is not affected.
  `POST /admin/cluster/bootstrap` is now accepted only on the lowest node ID in `cluster.peers`
  (the node that initialises a cold cluster itself); any other node answers `409` and writes
  nothing, since two initialisers would hold two cluster IDs. If that node cannot start on a
  cold cluster, remove it from `cluster.peers` on every node first.
- **A cluster node out of contact with the leader refuses storage reads** (OpenSpec change
  `cluster-read-fencing`): a follower serves a read only within `cluster.read_lag_threshold_ms`
  of its own answer to the leader's previous request, which the last `AppendEntries` it accepted
  echoes back (#957), from a leader that a quorum acknowledged less than 2 s earlier, once it
  has applied that leader's commit index; a leader only within that
  threshold of its last quorum acknowledgement. Otherwise reads answer `503` with
  `HEARTH_CLUSTER_UNAVAILABLE`, where they used to return data that could be stale. A single
  node is not affected. `/readyz` on such a node answers
  `503` with `"cluster": "not_in_contact"` (or `"replication_lag"` while it applies a backlog).
- **A cluster node out of contact accepts no credential**: bearer token validation, session
  lookups, refresh, token introspection, `/oauth/authorize` permission decisions and token
  exchange answer `503` `HEARTH_CLUSTER_UNAVAILABLE`, also for a token or session the node has
  cached. They used to accept it, or answer `401`, `active: false` or `allowed: false`. Retry a
  `503` on another node. Browser sign-in sessions on such a node are sent to the sign-in page.
- **A cluster node installing a snapshot refuses reads and credentials**: from the start of the
  install, reads and token or session checks answer `503` `HEARTH_CLUSTER_UNAVAILABLE`, and
  `/readyz` reports `"cluster": "installing_snapshot"`. The node serves again only after the
  snapshot is stored, its revocation, realm-status and DPoP-block caches are rebuilt from it,
  and the leader has contacted it after that, so a token the snapshot revokes is refused from
  the first answer. They used to see a partly installed store, so a valid token could get `401`
  or `403`, whatever `cluster.read_lag_threshold_ms` was set to. A failed install, or a failed
  cache rebuild, keeps the node refusing until it restarts.
- **Breaking (cluster mode): Raft heartbeat 250 ms; `cluster.read_lag_threshold_ms` defaults
  to, and may not be below, 1250 ms** (#957): the heartbeat setting goes from 500 ms to 250 ms
  (openraft also uses it as the `AppendEntries` timeout, and sends a heartbeat on each of its
  ticks, every 375 ms). The default threshold goes from 500 ms to 1250 ms: a follower's contact
  counts from its answer to the leader's previous request, one tick before the next heartbeat
  arrives, or two when one answer was lost, so by default a follower may serve reads up to
  1250 ms behind the leader. `hearth config validate` and `serve` refuse a threshold below
  1250 ms (three ticks plus 125 ms). After an election, a node restart or a healed
  partition, a follower is in contact again one round trip later.
- **Breaking (cluster mode): peer wire format**: the cluster `AppendEntries` message gains the
  fields `leader_quorum_ack_age_ms` and `follower_stamp_echo`, and its answer the field
  `follower_stamp` (the follower's clock reading, which the leader echoes; #957). A node of this
  release counts no contact from an older-build leader, so upgrade every node together.
  Mixed-version clusters are unsupported. There are no deployed clusters to migrate.
- **Raft snapshots are files, streamed, not held in memory** (P-2, `cluster-file-snapshots`):
  a clustered node keeps its snapshot in `{data_dir}/raft-snapshots/`, encrypted at rest under
  its system KEK, and serves it again after a restart. A build and an install each need well
  under 512 MiB of extra memory at 1,000,000 users, where the old in-memory snapshot (about
  2 GB) could exhaust a 4 GiB node. A received snapshot is checked whole (counts and SHA-256)
  before it changes the store. Allow free disk of about twice the compressed store in the data
  directory during a build. **Breaking for clusters:** the snapshot wire format changed, so
  every node must run this release or later. Mixed-version clusters cannot exchange
  snapshots. The leader now waits up to 15 minutes for a follower to acknowledge an install
  (openraft's `install_snapshot_timeout`, previously 200 ms, which made large installs repeat).

### Fixed
- **A cluster node that rejoins after a partition no longer serves stale reads** (#957): a
  follower dated its contact with the leader from the arrival of an `AppendEntries`, so a
  request held in a TCP buffer through a partition and delivered when it healed opened the read
  gate on the commit index of when it was sent, seconds earlier. Reads then missed writes
  acknowledged more than `cluster.read_lag_threshold_ms` before (Jepsen `staleness`). A follower
  now dates each contact from its own clock as the leader echoes it back (see `### Changed`), so
  a late request gives no contact.
- **A Raft snapshot holds exactly the state at its index** (#818): the build read the live
  store while the node kept applying entries, so a snapshot could hold writes after the index
  its metadata declared. It now reads one point-in-time view taken when the build is asked for.

### Security
- **PHP SDK: symfony/serializer 7.4.24** (CVE-2026-133761, CVE-2026-133752): the SDK now requires
  `symfony/serializer` `^6.4.51 || ^7.4.24` (was `^6.4 || ^7.0`), so Composer no longer installs a
  release where a deeply nested CSV header makes `CsvEncoder::decode()` crash or exhaust memory,
  or where denormalizing through a discriminator map or `object_to_populate` writes properties
  marked `#[Ignore]`. The lockfile moves from 7.4.23 to 7.4.24. Run
  `composer update symfony/serializer` in apps that use the SDK.

## [4.14.0] — 2026-11-24

### Security
- **cookie 0.18.3** (RUSTSEC-2026-0594): the lockfiles move from cookie 0.18.1, whose private
  (encrypted) cookies can repeat a nonce in a process that forks. Hearth gets cookie only through
  ureq's cookie store, which does not enable private cookies.

## [4.13.0] — 2026-11-22

### Added
- **`hearth backup restore` logs its progress** (#912): every 10 seconds, a `restore progress`
  line gives the pass (`check`, then `import`), the archive member, the records handled so far,
  the rate and the elapsed time, and a `restore pass done` line gives each pass's totals. The
  lines hold counts and rates only. A restore of 10M users used to log nothing for 46 minutes
  between the integrity check and the summary.

### Fixed
- **`hearth backup restore` no longer slows down as the restored store grows** (#912): the
  command did not run the SST compaction that `hearth serve` runs in the background, so every
  flushed memtable stayed its own SST file, and each new key that a restore wrote was checked
  against all of them. It now runs the same count-triggered compaction on a second thread while
  it restores. On 2 CPUs with the disk limited to 125 MB/s, a restore of 10M users took
  880 s instead of 2,703 s, with at most 27 SST files open instead of 274.

### Security
- **url 2.5.9** (RUSTSEC-2026-0592): the lockfiles move from url 2.5.8, in which
  `Url::origin()` on a deeply nested `blob:` URL overflows the stack and aborts the process.
  Hearth's own code does not call `Url::origin()`.

## [4.12.4] — 2026-11-20

### Fixed
- **Writes that create or delete a user or a live session no longer get slower as SST files
  accumulate** (#905): to keep the exact user and session counts (#644), each such write checked
  whether its key already existed, and that check decrypted a Bloom filter block of every SST file
  again, while it held the lock that orders all writes. It now keeps those filter blocks (and the
  index blocks) in the block cache (`storage.block_cache_bytes`), so a new key costs one
  in-memory filter check per file. The counts stay exact. In a local test with 64 SST files, the
  check of a new key took 6 µs instead of 73 µs. A restore of 1M users (release build, fsync on
  every write) took 61 s instead of 76 s with background compaction, and 172 s instead of 495 s
  without it.

## [4.12.3] — 2026-11-20

### Security
- **SMTP email delivery uses lettre 0.11.24**, which fixes four advisories in lettre 0.11.23:
  forged SMTP replies after `STARTTLS` (RUSTSEC-2026-0560), SMTP command injection through a bare
  LF or CR in a message (RUSTSEC-2026-0561), a panic on an `EHLO` reply line of only white space
  (RUSTSEC-2026-0562), and delivery to a different address for a quoted local part
  (RUSTSEC-2026-0563).

### Fixed
- **`POST /admin/backup` no longer stops the writes of other requests** (#891): the backup wrote
  its archive (and a temporary copy of each part of it) through the page cache, and the kernel
  wrote gigabytes of it to the disk at once. Each WAL sync on the same disk waited behind that
  write, for seconds, so the write limit (`storage.max_writes_in_flight`) refused other writes
  with `503`: on AWS at 10M users, 2.5 % of the requests during the backup. The backup now syncs
  its files after each 1 MiB, so a WAL sync waits behind at most 1 MiB of it. In a local test
  with 3M users and the disk capped at 125 MB/s, a backup made 2,844 `503` refusals before and
  none after, and it took about as long (40 s instead of 39 s).
  A client that writes the downloaded archive to the server's disk should sync it as it writes
  it, as the restore drill's client now does.
- **A restore writes users in batches, not one durable write per user** (#887):
  `hearth backup restore` and `POST /admin/backup/restore` wrote each user of `users.ndjson`
  with its own durable write, and each user waited for two fsyncs. On an AWS gp3 volume that was
  about 175 users/s, so a restore of 10M users took about 18 hours. The restore now imports the
  users of a tenant realm in batches of 512 through the same path as
  `POST /admin/users/import`, which shares each fsync among many users: in a test, a restore of
  600 users made 15 fsyncs instead of 1,205. The report, the conflicts and the overwrite mode are
  unchanged. Operator accounts in the system realm are still restored one by one.
- **A restore writes the other large members in batches too** (#896): after the users, a restore
  wrote each MFA factor, group, organization, role assignment, group and organization membership,
  consent, agent, federation link, SCIM mapping, invitation and revocation with its own durable
  write, about 200 records/s locally and 175–300 records/s on an AWS gp3 volume, so 10M role
  assignments took 10–16 hours. These members are now restored 512 records at a time, and the
  records of a batch share one fsync: locally, 37,000–69,000 records/s instead of 180–265. Each
  record is still validated and written on its own, as one atomic write, and the report, the
  per-record errors, the order of the members and the restore modes are unchanged. A batch of
  revocations bumps the revocation epoch once instead of once per token. Clients, roles,
  permissions, scopes, identity providers, webhook subscriptions and retiring keys, which a
  realm holds few of, are still restored one by one, and so is a restore into a cluster.
- **A restore shares each fsync among 512 users, not 64** (#903): after #896, users were the
  slowest part of a restore. A restore shared each fsync among at most 64 users, the depth of
  `POST /admin/users/import`, while the other members share it among 512 records. A restore now
  shares each fsync among up to 512 users. In a local test (fsync on every write), a restore of
  1M users made 1,959 fsyncs instead of 15,630 and took 67 s instead of 132 s (14,900 users/s
  instead of 7,600). `POST /admin/users/import` keeps 64 users per fsync, so one request holds
  the shared commit of the other writes no longer than before. Validation, per-user results and
  the restore modes are unchanged.
- **A start with `HEARTH_KEK` set no longer reads the whole store** (#888): at each start, the
  check that every stored key opens under `HEARTH_KEK` listed the realms of the store by reading
  and decrypting every record of every SST file, and it held each file's records in memory at
  once. The start time grew with the store, and the heap during the start grew with the largest
  SST file: on AWS, a 10M-user store took about 125 s to start, with up to 9 GB of heap. The
  check now reads about one block per realm in each SST file. In a local test with 4M users
  (5.9 GB store, largest SST 5.7 GB), after a `kill -9`, the start went from 23.3 s to 0.3 s,
  and the peak heap from 8.3 GB to 103 MB. With 3M users after a clean stop, the start went from
  14.4–15.0 s to 0.35 s, and the peak heap from 2.6 GB to 180 MB. `POST /admin/backup` listed
  the realms of its snapshot in the same way, and now also reads one block per realm. The start
  log now shows the time of the WAL read, the SST open, the WAL replay and the key check.
- **An idle server no longer uses a large part of a core for the search index** (#889): the
  search index merger ran every second. When it found less than a batch of 1,024 pending user
  writes, it had read the whole list of pending writes, and with it a deleted entry for every
  user write merged since a compaction last removed them. After an import, that is one per
  imported user: in a local test with 4M users, a server without requests used 34–49 % of a
  core until the hourly full compaction. The merger now waits twice as long after each such
  run, up to 60 s, and runs every second again as soon as a run fills a batch. In the same
  test, the idle server now uses 0.8 % of a core. Search results do not change: a search reads
  the pending writes itself.
- **A refresh-token grant makes one durable write, not four** (#890): a refresh wrote its
  `TokenRefreshed` audit event, the session's new expiry, the presented token's single use and
  the grant family's new token as four writes, and each waited for its own WAL fsync. Each write
  held a place of `storage.max_writes_in_flight` in turn, so on AWS (c7i.large, gp3) the write
  limit refused refreshes from about 900/s with `503`. A refresh now writes all four in one WAL
  record. In a local test with a 3.7 ms fsync on two cores, the clean refresh rate went from
  about 600/s to at least 1,200/s, and the p50 from 28 ms to 7 ms.
- **A refresh refused with `503` no longer spends its refresh token** (#890): when the write
  limit refused the grant family's write, the token's single use was already durable. A client
  that retried with the same token, as `Retry-After` asks, was answered as a token replay: the
  server returned `400 invalid_grant` and revoked the grant family and the session. A refused or
  failed refresh now writes nothing, and its retry with the same token succeeds. In cluster mode
  the claim and the rotation are still two Raft proposals.

## [4.12.2] — 2026-11-17

### Fixed
- **A clean stop no longer waits for the search index backlog** (#865): after a large import, the
  search index merger applied the whole outbox backlog in one run, and the process could not exit
  until that run ended. A `systemctl stop` then outlasted the systemd stop timeout (90 s by
  default), and systemd ended Hearth with `SIGKILL`. The merger now stops after the batch in
  progress when a shutdown starts. The next start applies the rest of the backlog.
- **The search index catches up faster after a large import** (#870): each merge of the search
  index outbox read the outbox from its start and passed the deleted entries of all earlier
  merges, so each batch was slower than the batch before it. A merge now continues from the last
  entry that the previous merge applied. In a test with 50,000 users with random names, the time
  to apply the whole outbox went down by 38 %.
- **A restore no longer holds the realm in memory** (#867): `POST /admin/backup/restore` and
  `hearth backup restore` read every member of a realm into memory, decrypted each member whole
  and collected the password hashes and the audit events of the realm. The heap of a restore
  grew by about 3.4 KiB for each user, so a server with less free memory than the realm data
  could stop with an out-of-memory error during a restore. The restore now reads the archive as
  a stream: one decrypted chunk of 64 KiB, one record and one chunk of 512 audit events at a
  time. Its extra memory no longer grows with the archive. A restore into a realm that already
  holds data also keeps the ids of the realm's audit events and one report entry per conflict.
  The restore reads the archive twice: the first pass checks every member and parses every
  record, and only the second pass writes. A member that does not decrypt, a malformed record
  line, an unknown member or a member that is in the archive twice now stops the restore before
  anything is written, wherever it is in the archive.

### Changed
- **Backup archive format version 4** (#867): the password hash of a user is now on the user's
  line of `users.ndjson`; there is no `credentials.ndjson` member. The members are written in
  the order a restore imports them. A restore refuses archives of format version 3 or lower
  (written by 4.12.1 and earlier) with `unsupported archive format version`. Take a new backup
  after the upgrade.

## [4.12.1] — 2026-11-15

### Fixed
- **Partial compaction runs again under a steady write load** (#862): since 4.12.0, the small SSTs
  that the early flush and the WAL rotation flush write at the end of each WAL segment stopped
  every size-tier run before it had enough SSTs to merge. Only the periodic sweep merged SSTs, so
  the SST count grew (49 in a 20-minute refresh load test) and reads that miss the hot tier slowed
  down. A small SST now joins the run of its larger neighbors.
- **A backup no longer holds the realm in memory** (#866): `POST /admin/backup` and `hearth backup`
  collected each section of a realm in memory and encrypted it whole. At 10,000,000 users in one
  realm the heap grew from about 650 MiB to 9,632 MiB, so a server with less free memory could stop
  with an out-of-memory error during its own backup. The export now reads one record at a time
  from the snapshot and encrypts each member in chunks of 64 KiB, and the response streams the
  archive file with a `Content-Length` header. The extra memory of a backup is now a few MiB,
  whatever the number of users. The backup also needs temporary disk space for its largest member
  (see the backup guide). A restore still holds one realm in memory (#867).

### Changed
- **Backup archive format version 3** (#866): each archive member is now encrypted in chunks of
  64 KiB (AES-256-GCM, STREAM construction). Each chunk is authenticated with its number and a
  last-chunk flag, so a restore refuses a member with a reordered, removed or cut chunk. A restore
  refuses archives from earlier versions (format version 2 or lower) with
  `unsupported archive format version`. Take a new backup after the upgrade.

## [4.12.0] — 2026-11-14

### Added
- **Rotation of `HEARTH_KEK`** (#649): to rotate the key-encryption key, restart Hearth once
  with the new value in `HEARTH_KEK` and the old value in the new `HEARTH_PREVIOUS_KEK`. Before
  the engines start, Hearth wraps every stored key again under the new KEK (signing, retiring,
  SAML and ID-token keys, and the MFA data key, DPoP nonce secret and audit chain key of each
  realm). The keys keep their values. A wrong `HEARTH_PREVIOUS_KEK` changes nothing, and a
  changed `HEARTH_KEK` without it now fails at startup with an error that names it. Single node
  only. The procedure is in `docs/guides/config-migration.md`.

- **Per-client `require_pkce` setting** (#780): an admin can let one confidential client (a client
  secret or `private_key_jwt`) send authorization requests without PKCE. Set
  `realms.<name>.applications.<app>.require_pkce: false` in `hearth.yaml`, or `require_pkce` on
  `POST /admin/applications`, `POST /clients` and `PATCH /admin/applications/{id}`. The default is
  `true`, and the client JSON of the admin routes now shows the value. A public client always needs
  PKCE: `false` for a public client fails config validation and is refused by the admin API
  (`400`). Dynamic client registration cannot set it. A backup keeps the value.

### Changed
- **`GET /admin/users` pages with a key cursor** (#644): `next_cursor` is now the ID of the last
  user of the page, not a decimal offset, and the next page starts after that user. A user deleted
  during a walk no longer makes the client skip another user, and a deep page no longer reads
  every user key before it. A decimal offset or any other value that the endpoint did not return
  gets `400` (`invalid cursor`). With `search`, the cursor is still a decimal offset. The user
  export (`GET /admin/users/export`) reads the realm with the same walk.
- **The admin UI user lists page with previous and next links** (#644): the realm user list and
  the admin-user list (`/ui/admin/admin-users`) now show "previous" and "next" links and the
  "X–Y of N" count, not page numbers. Each link carries the ID of the first or last user of the
  page (`?after=` or `?before=`), and the next page starts after that user in the sort order. A
  user deleted while an operator reads the list no longer moves another user onto a page that the
  operator already saw, and a deep page no longer reads every user before it. Without a sort, the
  list is in email order (before, user-ID order). A search (2 or more characters) still pages by
  page number.
- **A refused single-node write names the write limit, not a cluster** (#836): the log now
  says `storage write limit full: ... (storage.max_writes_in_flight)` and `request refused:
  temporarily unavailable (503)`, not `cluster unavailable (write limit full)`. The `503` body's
  `error_description` says "The server cannot serve this request right now", not "The
  cluster". `error` (`cluster_unavailable`) and `error_code` (`HEARTH_CLUSTER_UNAVAILABLE`) do
  not change.
- **The audit list shows the newest events first** (#644): `GET /admin/audit`,
  `GET /admin/api/realms/{realm}/audit/events` and the admin audit page now return the newest
  events, newest first, when the request has no start time. They read back in growing time
  windows (1 hour, 1 day, 7 days, 30 days, 365 days, then the rest of the log) and stop when the
  page is full, so a large audit log no longer slows the page or takes memory from sign-ins.
  Before, they loaded the whole log and returned its oldest events. With a start time, events
  still come oldest first from it, and the read now stops when the page is full.
- **Breaking:** **Store format 2, with an exact user count** (#644): the storage engine now keeps
  the number of users of each realm and changes it in the same write as the user record, so the
  count stays exact after a crash and on every cluster node. The user list of the admin API and
  the admin UI reads its total from this count and reads only the requested page, so a first
  page no longer reads every user of the realm. A build with this change refuses a data
  directory of store format 1 at startup: restore a backup archive into a new, empty data
  directory (see `docs/guides/upgrading.md`).
- **Breaking:** **Store format 3, with user sort indexes** (#644): the storage engine now keeps
  one index for each sort column (email, name, status, created) and direction of the admin UI
  user list, written in the same batch as the user record. A sorted user list without search text
  reads only the requested page instead of every user of the realm. The name sort now ignores
  case, and users with an equal value sort by user ID. A build with this change refuses a data
  directory of an earlier store format at startup: restore a backup archive into a new, empty
  data directory (see `docs/guides/upgrading.md`).
- **Breaking:** **Store format 4, with a live-session index** (#644): each session write now
  also keeps one index entry for each session that is not revoked, in the same write as the
  session record, and the storage engine keeps the count of these entries. The realm session
  list (admin API and admin UI) reads only the requested page of sessions and takes its total
  from this count. Before, it read every session record of the realm, revoked sessions included.
  The idle and absolute session-timeout sweep reads each live session once per run, not once per
  page, and a realm suspend or archive reads only the live sessions. A build with this change
  refuses a data directory of an earlier store format at startup: restore a backup archive into
  a new, empty data directory (see `docs/guides/upgrading.md`).
- **Breaking:** **Store format 5, with a trigram search index** (#644): each user write that
  changes the email or display name, and each user create and delete, now also puts one search
  outbox entry in the same atomic write as the user record. A background task applies the
  entries, about once a second, to an index of the 3-character windows (trigrams) of each user's
  lowercased email and display name. User search does not read this index yet; a later change
  moves search to it, so a search no longer reads every user record of the realm. The privacy
  guide lists the new keys: a user delete removes the user's index entries when the task applies
  it. A build with this change refuses a data directory of an earlier store format at startup:
  restore a backup archive into a new, empty data directory (see `docs/guides/upgrading.md`).
- **Breaking:** **Store format 6: the admin UI session list pages newest first** (#847, part of
  #644): each session that is not revoked now also has two created-time index entries
  (oldest-first and newest-first), in the same write as the session record. The realm session
  list of the admin UI (`/ui/admin/realms/{realm}/sessions`) reads this index with a key cursor
  (`?after=` / `?before=`, no page numbers). The Active, Expired and All filters and the
  Created order now apply to every session of the realm. Before, they applied only to the
  sessions of the current page, and a page held sessions in random order. Changes for
  operators: the Expires column no longer sorts; the Active and Expired filters show no count
  (the All filter shows the exact number of live sessions); a filtered page can hold fewer rows
  than the page size and still have a next page, because one page reads at most 2,000 index
  entries. The admin API session list does not change. A build with this change refuses a data
  directory of an earlier store format at startup: restore a backup archive into a new, empty
  data directory (see `docs/guides/upgrading.md`).
- **Breaking:** **User search reads the search index, not every user** (#644): the user search
  of the admin UI and `GET /admin/users?search=` reads only the users whose search index entry
  holds every 3-character run of the query, and the users with a write that the index does not
  hold yet. The results and the total stay exact. Before, each search read every user record of
  the realm. Changes for operators and integrators:
  - A query of 1 or 2 characters matches the users whose email starts with it. Before, a query
    of 1 character returned all users in the UI and no users in the REST API, and a query of 2
    characters searched the email and the display name anywhere.
  - A glob with no 3 characters in a row that does not start with a character (for example
    `*a*`) is too broad: the REST API returns `400`, and the admin UI shows a message.
  - A search with no sort column is in email order. Before, it was in user-id order.
  - Up to 10,000 matches are sorted in memory; with more, the search reads the sort index of
    the column until the page is full.

### Fixed
- **A `migrate_from` / `copy_from` realm migration lists the source users in one pass** (#644):
  before, the startup migration listed the source users in pages of 200, and each page walked
  the user keys of the realm up to its start. The work grew with the square of the number of
  users (for 1M users, about 5,000 walks of the realm). Now one key-cursor walk reads each source
  user once.
- **Two admin UI buttons now work under the CSP** (#820): the session **Revoke** button now asks
  "Revoke this session?" before it revokes, and the **Reset** button of the raw config editor now
  puts back the saved YAML. Before, both used inline event handlers, which the admin CSP
  (`script-src 'self'`) blocks, so the revoke had no confirmation and the reset did nothing. The
  dev mailcatcher's delete and clear buttons now ask for confirmation, for the same reason.
- **The `status`, `username` and `attr` filters of `GET /admin/users` read the whole realm**
  (#644): before, they read only the first 10,000 users and always answered
  `next_cursor: null`, so they returned at most one page of the matches among those users. Now a
  filtered request walks from its cursor until the page is full or it has read 10,000 users, and
  answers a `next_cursor` when more can follow. A page can then be short or empty and still have
  a `next_cursor`. A `status` filter reads only the users with that status, through the status
  sort index. An `email` filter, also with other filters, reads one user through the email index.
- **SCIM `GET /Users` reads the whole realm, not only its first 1,000 users** (#644): before, the
  list read at most 1,000 users, so a client did not see the other users, `totalResults` stopped
  at 1,000, and an `eq` filter did not find a user past them. Now a page without a filter reads
  only its own users and gives the exact `totalResults`, and a page in sequence starts where the
  last one ended. `eq` on `userName`, `emails.value`, `externalId` or `id` reads an index;
  `externalId` is now case-exact, as RFC 7643 defines it. Any other filter reads every user, and
  in a realm with more than 10,000 users it gets `400` with `scimType` `tooMany`.
- **SCIM `GET /Groups` reads the whole realm, not only its first 1,000 groups** (#644): before,
  the list read at most 1,000 groups, so a client did not see the other groups, `totalResults`
  stopped at 1,000, and a filter did not find a group past them. Now a page without a filter
  reads only its own groups at `startIndex` and gives the exact `totalResults`. A filter reads
  every group, and in a realm with more than 10,000 groups it gets `400` with `scimType`
  `tooMany`.
- **An audit event is no longer lost when the single-node write limit is full** (#836): a write
  that holds only audit events may use twice `storage.max_writes_in_flight`. Before, a token
  refresh (and other operations whose audit event does not stop the operation) could succeed
  while the limit refused its audit event (`Audit append failed (non-blocking)` in the log).
- **Writes no longer stop for a memtable flush at each WAL rotation** (#836): a WAL rotation
  (every `storage.wal_max_size_bytes`, 256 MiB) flushed the memtable to an SST while every write
  waited. In a 180-minute test at 120 sign-in journeys/s, each rotation stopped writes for about
  120-270 ms and the server refused some of them (`503`). The memtable is now also flushed
  without stopping writes when the WAL is 1/32 of its maximum size from a rotation, so the flush
  at the rotation is small.
- **Audit queries apply every filter**: a query with both an actor and an action filter ignored
  the action, and a query with an actor or action filter and an `agent_id` or `tool` filter
  counted events toward the limit before it filtered them, so a page could be short.
- **The authorization endpoint accepts a form POST** (#781): a `POST /authorize` or
  `POST /realms/{realm}/authorize` with `Content-Type: application/x-www-form-urlencoded` now
  starts the browser sign-in flow with the same parameters and checks as a `GET` (OIDC Core
  §3.1.2.1). It answers `303` to the UI authorize page. Before, it got `415`. A JSON `POST` keeps
  the Hearth JSON API without change.
- **`prompt=login` and `max_age` force a new sign-in, and ID tokens carry `auth_time`** (#782):
  a browser authorization request with `prompt=login`, or with a `max_age` that is less than the
  time since the last sign-in, now shows the sign-in page before it issues a code (OIDC Core
  §3.1.2.1). Before, Hearth issued the code from the current session. With `prompt=none` such a
  request gets `login_required`. The new sign-in opens a new session and revokes the old one, as
  every sign-in does. Every ID token from a browser sign-in now has `auth_time`, the time the
  sign-in (with any second factor) completed. A `max_age` that is not a non-negative integer gets
  `invalid_request`. `max_age` is read from the query string only, not from a request object or
  a pushed request.

### Security
- **Breaking:** **Backups use their own passphrase** (#649): `hearth backup create`,
  `hearth backup restore`, `POST /admin/backup` and `POST /admin/backup/restore` now wrap and
  unwrap the archive key with `HEARTH_BACKUP_PASSPHRASE`, not with `HEARTH_MASTER_KEY`. A lost or
  rotated master key no longer loses the backups, and a leaked backup passphrase does not open a
  data directory. The HTTP routes refuse to run without the variable; the CLI asks for the
  passphrase when the variable is not set (`backup create` only with `--encrypt`). To restore an
  archive from an earlier build, set `HEARTH_BACKUP_PASSPHRASE` to the old `HEARTH_MASTER_KEY`.
- **A `code_verifier` for a code without a challenge is refused** (#780): a token request that
  sends `code_verifier` to exchange a code issued without `code_challenge` now gets
  `invalid_grant` (RFC 9700 §4.8.2). Before, the verifier was ignored.

## [4.10.0] — 2026-11-11

### Added
- **Store format version** (#646): the data directory now holds a `FORMAT` file with the store
  format version (`hearth-store-format 1`). Hearth writes it when it opens a data directory that
  has none. A build refuses at startup a data directory with a different store format version,
  before it reads a record, and the error names `docs/guides/upgrading.md`. Hearth does not
  migrate a data directory between store format versions: to move to a release with a new
  store format, restore a backup archive into an empty data directory (see the upgrade guide).
- **A backup metric and alert** (#648): `/metrics` now has
  `hearth_backup_last_success_timestamp_seconds{source}`, the time of the last successful
  `online` (`POST /admin/backup`) and `offline` (`hearth backup create`) backup, or `0` if none.
  Each backup writes its time to a small file in `storage.data_dir`, so a backup that the CLI took
  while the server was stopped also counts. `deploy/monitoring/` adds the `HearthBackupTooOld`
  alert (no backup for more than 26 hours) and a backup-age panel on the dashboard.

### Fixed
- **Writes continue during a backup** (#643): `POST /admin/backup` no longer holds the node's
  writes while it reads a realm. Before, every write (sign-ins, token refreshes, sign-ups, admin
  changes, audit records) waited for the read pass, and once `storage.max_writes_in_flight`
  writes waited, the next ones failed with `503`. A backup now reads one storage snapshot, taken
  at its start, for all its realms, so the archive is also one point in time across realms (it
  was one point in time per realm). While a backup runs, the node keeps the SST files that the
  snapshot reads, so compaction frees their disk space only when the backup ends. Each backup
  adds one SST file.
- **Session cleanup sweep evicts every expired session in one pass**: expired sessions past the
  first page were evicted on later cleanup ticks, so `SessionEvicted` events and session-version
  bumps came late. Such sessions were already refused on read.

### Security
- **rustix 1.1.6** (RUSTSEC-2026-0486): the lockfiles move from rustix 1.1.4, which the advisory
  marks unsound in its `xattr` functions, to 1.1.6.

## [4.9.0] — 2026-11-10

### Added
- **Prometheus alert rules and a Grafana dashboard** (#648): `deploy/monitoring/` ships
  `prometheus/hearth-alerts.yml` (15 alerts: instance down, 5xx rate, WAL write fence, low and
  filling data disk, slow WAL fsync, failed compaction, SST file count, refused writes, audit chain
  failure, unannounced revocations, rate limiters off, Argon2id and user-create shedding), their
  `promtool` unit tests, and `grafana/hearth-dashboard.json`. `deploy/monitoring/README.md` explains
  each alert and what to do. `make monitoring-check` checks them.
- **Storage metrics for alerts** (#648): `/metrics` now has
  `hearth_storage_wal_fsync_duration_seconds` (WAL fsync latency),
  `hearth_storage_compactions_total{kind,outcome}`, `hearth_storage_compaction_duration_seconds{kind}`,
  `hearth_storage_compaction_last_success_timestamp_seconds`, and
  `hearth_storage_data_dir_available_bytes` and `hearth_storage_data_dir_total_bytes` (the free and
  total space of the file system that holds `storage.data_dir`, read at each scrape). See the
  metrics table in the configuration reference.
- **A `hearth.export` seed role** (#637): every new realm now has a `hearth.export` role that holds
  only the `hearth.export` permission. Assign it next to a sub-admin role (for example
  `hearth.users.admin`) to let that sub-admin export its realm. Alone it grants nothing, because
  every export endpoint also requires an admin permission. Before, the only role with
  `hearth.export` was `realm.admin`, which is full superuser access, so a sub-admin could not get
  export rights. A realm created before this release does not get the role automatically.

### Removed
- **The reserved-permission bypass on role requests** (#637): `CreateRoleRequest` and
  `UpdateRoleRequest` in the Rust library no longer have `allow_reserved_permissions`. A custom
  role can never hold a `hearth.*` permission. No HTTP endpoint or config key changes: the field
  was never read from a request body.

### Security
- **Token exchange runs the pre-token webhook** (#763): the token-exchange grant
  (`urn:ietf:params:oauth:grant-type:token-exchange`) at `POST /token` and
  `POST /realms/{realm_name}/token` now calls the realm's pre-token webhook before it issues the
  token, and obeys `on_error`. If the webhook fails and `on_error` is `fail_closed`, the grant
  issues no token, as the other user grants do. The webhook's `extra_claims` now reach the
  exchanged token.
- **The consent approval applies the current MFA requirement** (#765): `POST /ui/oauth/consent`
  now does the second-factor and required-action checks of the authorization request again before
  it records the consent and issues the code. If the realm or the client starts to require a second
  factor while the consent page is open, a session that proved no second factor gets
  `login_required` (or the enrolment page, if the user has no factor yet). Before, the approval
  issued the code.
- **A reused authorization code ends the grant of its first exchange** (#783): when an
  authorization code is presented a second time at `POST /token` or
  `POST /realms/{realm_name}/token`, Hearth now revokes the tokens that the first exchange issued
  (RFC 6749 §4.1.2, RFC 9700 §4.5). The access token then fails at UserInfo and introspection, and
  the refresh token gets `invalid_grant`. The second request still gets `400 invalid_grant`.
  Hearth keeps the record of an exchanged code until the code expires
  (`oidc.authorization_code_ttl`), so a reuse after that time is refused but revokes nothing.
  Before, the tokens of the first exchange stayed valid.

### Fixed
- **The audit prune now runs soon after startup** (#645): the daily sweep that applies the audit
  `retention_days` and `max_rows` and the realm quotas `max_audit_rows` and `max_disk_bytes` ran
  its first pass 24 hours after startup. A server that restarted more often than once a day never
  pruned, so its audit log grew without limit. The first sweep now runs 60 seconds after startup,
  then once every 24 hours.
- **The storage sizing guide named metrics that do not exist** (#648): it told operators to alert
  on `storage_hot_tier_hits` and `storage_hot_tier_misses`. It now gives the hot-tier hit rate from
  `hearth_storage_get_total{outcome}`. A new test fails when the docs or the shipped deploy files
  name a metric that Hearth does not export.
- **Token endpoint errors and caching follow RFC 6749 §5** (#639): at `POST /token` and
  `POST /realms/{realm_name}/token`:
  - an invalid, expired or reused authorization code now gets `"error": "invalid_grant"`. Before,
    the `error` was `"invalid authorization code"` (an `InvalidGrant` error was `"invalid grant"`).
    The status stays `400`, and `error_code` stays `HEARTH_INVALID_GRANT`.
  - a refresh token presented by a client other than the one it was issued to now gets
    `400 invalid_grant`. Before, it got `401 invalid_client`. A confidential client's refresh
    without client authentication still gets `401 invalid_client`.
  - every response now carries `Cache-Control: no-store` and `Pragma: no-cache`. Before, token
    responses had no cache headers.
- **A refresh token that is not valid gets `400 invalid_grant`** (#783): at `POST /token` and
  `POST /realms/{realm_name}/token`, a refresh token that is not valid, has expired or was revoked
  now gets `400` with `"error": "invalid_grant"` (RFC 6749 §5.2). Before, it got `401` with
  `"error": "invalid token"`, `"token expired"` or `"token revoked"`. The `error_code` stays
  `HEARTH_TOKEN_INVALID`, `HEARTH_TOKEN_EXPIRED` or `HEARTH_TOKEN_REVOKED`.
- **A `private_key_jwt` client can omit `client_id`** (#785): at `POST /token`,
  `POST /device_authorization`, `POST /as/par`, `POST /introspect`, `POST /revoke` and their
  `/realms/{realm_name}/…` twins, a request that authenticates with `client_assertion` and has no
  `client_id` now uses the client that the assertion names in `sub` (it must equal `iss`; RFC 7521
  §4.2, RFC 7523 §3). Hearth then verifies the assertion in full, as before. Before, `/token` and
  `/device_authorization` refused such a request with `400`. `POST /device_authorization` also
  accepts a client that sends its `client_id` only in the HTTP Basic header, as `/token` does.
- **A client that Hearth cannot identify gets `401 invalid_client`** (#785): at `POST /token`,
  `POST /device_authorization`, `POST /revoke` and their `/realms/{realm_name}/…` twins, a request
  with no `client_id`, or with a `client_id` that is not a client id, now gets `401` with
  `"error": "invalid_client"` and `WWW-Authenticate: Basic` (RFC 6749 §5.2). Before, it got `400`
  with `"error": "invalid client_id UUID"` or `"client_id required"`, or `401` with
  `"error": "client_id required"`.
- **A confidential client's authorization request without PKCE gets an error redirect** (#639):
  `GET /ui/oauth/authorize` and `GET /ui/realms/{realm_name}/oauth/authorize` now refuse a plain
  request without `code_challenge` from any client, public or confidential, with an
  `invalid_request` redirect to the registered `redirect_uri` (the `state` comes back). Before,
  only a public client got this redirect. A confidential client's request went on through consent,
  and then the user got a server error page (`500`). PKCE is still required for every client: no
  request without it gets a code.
- **A `prompt=none` authorization request with no signed-in user gets `login_required`** (#639):
  `GET /realms/{realm_name}/authorize` (and `/ui/realms/{realm_name}/oauth/authorize`) now answers
  a plain `prompt=none` request from a browser with no session with an `error=login_required`
  redirect to the client's registered `redirect_uri`, with the request's `state` (OIDC Core
  §3.1.2.6). Before, the browser went to the sign-in page, which a silent request must not show. A
  request with an unregistered `redirect_uri` gets the error page. A `prompt=none` request that
  uses `request` or `request_uri` still goes to the sign-in page.
- **The UserInfo endpoint answers POST** (#639): `POST /userinfo` and
  `POST /realms/{realm_name}/userinfo` now give the same answer as `GET` (OIDC Core §5.3.1: the
  endpoint must support both methods). The access token goes in the `Authorization` header. Before,
  `POST` got `405`.
- **Profile claims with no value are left out** (#639): `name`, `given_name`, `family_name`,
  `email` and `preferred_username` are no longer sent as empty strings in ID tokens, access tokens
  and UserInfo responses when the user's field is empty (OIDC Core §5.3.2). Before, a user with no
  first or last name got `"given_name": ""` and `"family_name": ""`.
- **Discovery states that `request_uri` is not fetched by reference** (#639): both discovery
  documents (`/.well-known/openid-configuration` and
  `/realms/{realm_name}/.well-known/openid-configuration`) now carry
  `request_uri_parameter_supported: false` and `request_parameter_supported: true`. Before, both
  fields were missing. OpenID Connect Discovery reads a missing `request_uri_parameter_supported`
  as `true`, so a relying party could send a `request_uri` that Hearth then refused. Hearth
  accepts only the `request_uri` that its PAR endpoint returns, and a signed `request` object.
- **Discovery lists the client assertion algorithms** (#639): both discovery documents now carry
  `token_endpoint_auth_signing_alg_values_supported`, `revocation_endpoint_auth_signing_alg_values_supported`
  and `introspection_endpoint_auth_signing_alg_values_supported`, each `["PS256", "ES256", "EdDSA"]`:
  the algorithms that Hearth accepts for a `private_key_jwt` client assertion. RFC 8414 requires
  them when `private_key_jwt` is listed. Before, they were missing, so a client could not know
  that Hearth refuses `RS256` for client authentication.
- **Operators can sign in with a passkey at the operator console** (#769):
  `POST /ui/admin/login/passkey-complete` now completes the sign-in in the system realm. Before, it
  answered `400` ("Realm not resolvable") for every assertion, also a correct one, so an operator
  could not sign in with a passkey.
- **Device approval refuses an archived client** (#764): `POST /ui/device` now refuses a user code
  whose client was archived (or deleted) after the device flow started, and shows the "invalid
  code" message. Before, the approval succeeded; the token endpoint still refused the device's
  poll, so the device got no token.
- **Realm deletes free the realm's audit state in memory** (#609): deleting a realm now also
  removes the realm's audit chain lock and its cached audit HMAC key from memory. Before, both
  stayed until the server restarted.

## [4.8.0] — 2026-11-06

### Added
- **Agents have an optional `endpoint_url`, and the Agent Card serves it as `url`** (#632). Set it
  on `POST /v1/agents` or `PATCH /v1/agents/{id}`; it must be an absolute `https` URL, and an
  empty string on update clears it. Before, `/.well-known/agent.json` always served `url: ""`;
  now it serves the endpoint, and leaves `url` out for an agent that has none.

## [4.7.13] — 2026-11-05

### Fixed
- **Agent audit events carry the delegation chain and the tool invocation context** (#632). The
  `AgentDelegation` event now records `delegation_chain`: the user, then each actor from the
  earliest to the newest. An allowed `POST /v1/tools/invoke` now records `actor`, `on_behalf_of`,
  `delegation_chain`, `tool`, `token_jti` and `dpop_jkt` in its `AgentToolInvocation` event.
  Before, that event had no metadata, so an audit query by `tool` did not find it.

## [4.7.12] — 2026-11-04

### Fixed
- **An approval request past its `expires_at` reads `Expired`** (#632). Before, a request that
  expired without a decision stayed `Pending` in `GET /v1/approval-requests/{id}` and in the list,
  and `?status=expired` found nothing. Now get and list report it as `Expired`, `?status=expired`
  lists it, and `?status=pending` no longer does.

## [4.7.11] — 2026-11-04

### Fixed
- **Five more realm names are reserved** (#631). `config`, `identity-providers`, `abuse`,
  `webhooks` and `approvals` are admin console route keywords under `/ui/admin/realms/{realm}/`,
  but a realm could take one of these names and collide with an admin route. Realm create and
  realm rename now refuse them as reserved. An existing realm with one of these names does not
  change.

## [4.7.10] — 2026-11-03

### Fixed
- **The audit prune deletes in batches of 10 000 events** (#735). Before, the retention and row
  limit prune read every event that it deleted into memory, deleted them in one write, and blocked
  the realm's audit writes until the end. Now each batch streams its events and commits on its
  own, so the prune of a large log needs memory for one batch, and an audit write waits for one
  batch at most. If a batch fails, the batches before it stay deleted.

## [4.7.9] — 2026-11-03

### Fixed
- **The daily audit prune enforces the realm quota `max_audit_rows`** (#630). Before, it had no
  effect. The prune now keeps no more events than the lower of the audit `max_rows` and
  `max_audit_rows`, and deletes the oldest. The prune also counts the events, and measures the realm
  for `max_disk_bytes`, without loading them into memory.

## [4.7.8] — 2026-11-03

### Fixed
- **Realm quotas load from `hearth.yaml`** (#630). The documented `realms.<name>.quotas` block
  (`max_users`, `max_orgs`, `max_clients`, `max_agents`, `max_sessions`, `max_audit_rows`,
  `max_disk_bytes`) refused to boot, and no other way set a quota. It now loads, and a create at a
  count limit fails with `429` and `HEARTH_QUOTA_EXCEEDED`. Each quota check now counts keys up to
  the limit and reads no records; before, it read every record of its kind in the realm.
  `max_audit_rows` is accepted but not enforced yet.

## [4.7.7] — 2026-11-02

### Fixed
- **`POST /authorize` refuses a pushed request with an unsupported `response_mode`** (#628). With
  a PAR `request_uri`, `POST /authorize` and `POST /realms/{name}/authorize` ignored the pushed
  `response_mode`, so a pushed mode such as `query.jwt` got a code. Both routes now answer `400`
  `invalid_request` (`unsupported_response_mode`), as the browser `/authorize` does. For embedders
  of the engine, `authorize()` now uses the `response_mode` of a signed request object (RFC 9101
  §4) and refuses an unsupported one.
- **The SAML endpoints answer with `HEARTH_SAML_*` error codes** (#629). The ACS, metadata and
  begin endpoints under `/ui/realms/{realm}/federation/saml/` answered a refusal with plain text
  and no code. They now answer with the JSON error shape of the REST API (`error` and
  `error_code`): a parse, signature, validity, replay or `RelayState` failure is
  `HEARTH_SAML_INVALID` (`400`), and an IdP that is not a SAML IdP of the realm is
  `HEARTH_SAML_ENTITY_NOT_FOUND` (`404`; the ACS answered `400` for it). The `5xx` answers do not
  change.

## [4.7.6] — 2026-11-01

### Changed
- **The token endpoint answers `400` for `invalid_dpop_proof` and `use_dpop_nonce`** (#626). Both
  token routes (`/token` and `/realms/{name}/token`) answered `401`, so a DPoP client library
  could treat the refusal as an authentication failure and not retry with the nonce. RFC 9449 §5
  and §8 give `400`. The `DPoP-Nonce` header is unchanged. Resource endpoints still answer `401`
  with `WWW-Authenticate`. A client that retries on `401 use_dpop_nonce` from the token endpoint
  must also retry on `400`.

## [4.7.5] — 2026-11-01

### Fixed
- **A required password change before consent no longer sends the user back to the login page**
  (#627). When a user had to change their password (`UPDATE_PASSWORD`) during an authorization
  and the client then asked for consent, the password change revoked the browser session that the
  consent approval is posted from. The flow now opens a new browser session after the password
  change, with the same second-factor proof as the revoked one, and shows the consent page.

### Security
- **A DPoP proof that fails the key-binding check at the token endpoint no longer spends its
  `jti`** (#624). On the refresh-token and token-exchange grants, the proof key must match the
  grant family's key or the subject token's `cnf.jkt`. A proof from another key was refused but
  still recorded its `jti`, so the key holder's later proof with that `jti` was refused as a
  replay. The `jti` is now recorded after the check passes, and before tokens are issued.

## [4.7.4] — 2026-11-01

### Security
- **An HTTPS-namespaced custom claim name may contain only URI characters** (#625). A claim
  mapping whose name starts with `https://` was accepted with any characters after the host,
  including spaces and control characters. Config load now refuses a name with a character
  outside `A-Za-z0-9` and `-._~:/?#[]@!$&'()*+,;=%`, and the error names the claim. Rename such a
  claim before you upgrade.

## [4.7.3] — 2026-11-01

### Security
- **`POST /admin/realms` and `PATCH /admin/realms/{id}` check authentication first** (#623). Both
  routes are disabled (realms live in `hearth.yaml`) and answered `405` to any caller. A request
  without a token now gets `401`, and a token without `hearth.realm.admin` gets `403`; a realm
  admin still gets the `405`.

## [4.7.2] — 2026-10-31

### Changed
- **`POST /admin/users/import` takes a request body up to 16 MiB** (#714). The body limit was
  the 1 MiB default, so a request got `413` at about 3,800 entries with password hashes, below
  the cap of 10,000 entries per request. The import now checks the admin token before it reads
  the body: a request without a valid token gets `401` (it got `413` for a large body, or `422`
  for a malformed one). The admin API guide and the OpenAPI document state both limits.

## [4.7.1] — 2026-10-31

### Security
- **Sign-in refuses a stored PBKDF2-SHA256 hash whose digest is shorter than 16 bytes**
  (hardening). The user import refuses such a hash (#701); a hash that `hearth migrate keycloak`
  or `hearth migrate auth0` stored now gets the same check at sign-in. Keycloak writes a 32-byte
  digest. A user whose stored hash has a shorter digest cannot sign in with a password: reset that
  user's password.

## [4.7.0] — 2026-10-31

### Added
- **`POST /admin/users/import` takes a password hash for each user** (#701). An entry's optional
  `password_hash` is a PHC string from another system: bcrypt (`$2a$`, `$2b$`, `$2y$`), `$argon2id$`,
  `$scrypt$` or `$pbkdf2-sha256$`. The user signs in with their existing password, and the first
  successful sign-in replaces the hash with an Argon2id hash. The import refuses an entry, with an
  error in `results`, when its hash is malformed, in another format, or asks for a work factor above
  the ceilings that sign-in applies. The response never contains the hash. The SDK admin clients now
  type the import request (`AdminImportUsersRequest`, `AdminImportUserEntry`).

## [4.6.18] — 2026-10-31

### Fixed
- **`hearth migrate auth0` imports a user whose bcrypt hash starts with `$2y$`** (#703). PHP's
  `password_hash()` writes this prefix. The import refused such a hash as an unrecognized format,
  so the user was not imported at all. The user now signs in with their existing password, and the
  first successful sign-in replaces the hash with an Argon2id hash.

## [4.6.17] — 2026-10-31

### Changed
- **`hearth backup keygen` writes a PKCS#8 v1 key** (#690): the key file had the PKCS#8 v2 form
  (RFC 5958, with the public key), which OpenSSL 3.0 (the version on Ubuntu 24.04) cannot read, so
  the `openssl pkey` command in the backup guide failed on such hosts. keygen now writes the v1
  form that `openssl genpkey -algorithm ed25519` writes. Keys from earlier versions keep working:
  Hearth reads both forms.

## [4.6.16] — 2026-10-30

### Fixed
- **A backup of a large realm no longer stops writes for most of an hour** (#695): `POST /admin/backup`
  read users 200 at a time, and each page walked every user key in the realm. Every write on the
  node (sign-in, token refresh, sign-up, admin changes, audit records) waits while a backup reads a
  realm, and at 1,000,000 users the reads took 36 minutes. A backup now reads the users in one
  walk. Writes still wait while a backup reads a realm, for a shorter time.

## [4.6.15] — 2026-10-29

No changelog entries for this release. The [GitHub release](https://github.com/hearth-auth/hearth/releases/tag/v4.6.15) lists its commits.

## [4.6.14] — 2026-10-29

### Fixed
- **A restore keeps each OAuth client's creation time** (#675): `hearth backup restore` gave each
  restored client the restore time as `created_at`, so the admin API and the admin console showed
  every client as new. A restore now keeps the archived creation time. Clients from the Auth0 and
  Keycloak migrations and from `hearth.yaml` still get the import time.

## [4.6.13] — 2026-10-29

### Changed
- **Go SDK: the Echo adapter uses Echo v5** (#688): `hearthecho` used `github.com/labstack/echo/v4`,
  which has two advisories with no v4 fix (GHSA-99jh-6h7p-pp36 in the reverse-proxy middleware,
  GHSA-246p-cpwv-v3jq in the rate limiter). It now uses `github.com/labstack/echo/v5` v5.4.2.
  **Breaking for Echo users:** your application must move to Echo v5, and handlers and the
  `WithTokenExtractor` and `WithOnUnauthorized` callbacks take `*echo.Context` instead of
  `echo.Context`. The SDK's other middleware does not change.

## [4.6.12] — 2026-10-28

### Changed
- **Cluster mode needs an explicit opt-in** (#650): cluster mode is experimental, and a node cut
  off from the leader can serve revoked sessions, lockout counts are per node, and the audit
  chain can fork. It used to start with only a warning. Startup and `hearth config validate` now
  refuse a `cluster:` section without `experimental_opt_in: true`, and the error names the key.
  **Breaking for cluster operators:** add `experimental_opt_in: true` to the `cluster:` section of
  each node before you upgrade. Single-node deployments are not affected, and one node is the
  supported deployment.

### Fixed
- **The purged-log startup refusal no longer tells operators to start a cluster node empty**
  (#670): the message said to move the node's data directory aside and start it empty under its
  old ID. The data directory holds `raft.db`, the node's Raft vote, and a node that forgets its
  vote can help elect a second leader. The message now says not to, and gives only the rebuild
  from a backup.
- **Python SDK: the device flow works, and the middleware answers 401 to a missing or invalid
  token** (#634): `start_device_flow()` posted to `/realms/{realm}/device/authorize`, which the
  server does not serve, so the device flow always failed with `404`. It now posts to the
  `device_authorization_endpoint` of the realm's discovery document, and raises `DiscoveryError`
  when discovery fails or names no such endpoint. The ASGI, WSGI and Django gates answered `403`
  to a missing or invalid token. They now answer `401` with `WWW-Authenticate: Bearer
  realm="hearth"`, with `error="invalid_token"` for a token that does not verify or that
  introspection reports as inactive. A valid token without the permission still gets `403`. In
  decision mode the server answers a bad token like a missing permission, so both get `403`.
- **Go SDK: calls time out, endpoints come from discovery, token requests are form-encoded, and the
  middleware answers 401 to a missing or invalid token** (#633): `NewClient` built an HTTP client
  with no timeout, so a server that never answered hung the caller. Every call now times out after
  10 s (`hearth.DefaultHTTPTimeout`); the new `WithHTTPTimeout` option sets another limit. The
  token, device-authorization, introspection and userinfo calls used paths that the SDK built
  itself, and `VerifyToken` guessed `{baseURL}/.well-known/jwks.json` when discovery failed. They
  now use the endpoints of the discovery document, fetched once per client, and a failed discovery
  returns `*DiscoveryError`. The token and device-authorization calls sent JSON; they now send
  `application/x-www-form-urlencoded` (RFC 6749, RFC 8628). The SDK sent `X-Realm-ID` to realm
  endpoints (`/realms/{realm}/...`), which the server refuses with `400 realm_mismatch` when the
  header does not name the realm in the path; it now sends the header only to global endpoints.
  `RequirePermission` answered `403` to a request without a token, and sent `401` without
  `WWW-Authenticate`. It now answers `401` with `WWW-Authenticate: Bearer realm="hearth"` (and a
  custom `OnUnauthorized` runs, not `OnDenied`), with `error="invalid_token"` for a token that does
  not verify or that introspection reports as inactive. A valid token without the permission still
  gets `403`; in decision mode the server answers a bad token like a missing permission, so both get
  `403`. In embedded mode the handler reads the verified claims with `hearth.ClaimsFromContext`.

## [4.6.11] — 2026-10-28

### Fixed
- **ID tokens name the sign-in methods in `amr`** (#619): no sign-in flow filled the `amr` claim,
  so a relying party could not check from the ID token that the user passed MFA. The ID token and
  the access token now carry RFC 8176 values: `pwd` for a password, `otp` for a TOTP or recovery
  code, `hwk` and `user` for a passkey, and `mfa` when the sign-in proved a second factor that the
  MFA policy accepts. A magic link, an email OTP and a federated sign-in add no value, and a token
  with no value has no `amr` claim. Browser sessions opened before this release do not record how
  the user signed in, so their tokens name only the second factor until the user signs in again. A
  sign-in that waits for its second factor during the upgrade starts again.
- **PHP SDK: `checkDecision()` asks the decision endpoint and fails closed** (#635): it posted to
  the OIDC `authorization_endpoint` from discovery instead of the decision endpoint
  `POST /oauth/authorize`, and it threw on a network error or an error answer. It now posts the
  token and `permission` (plus optional `organization_id` and `resource`) to `/oauth/authorize`
  and returns `['allowed' => false]` on any failure, without throwing. Only an explicit
  `"allowed": true` allows. The endpoint reads the realm from `X-Realm-ID`, so the call needs the
  new `realmId` argument of `HearthClient` (Laravel: `realm_id`, env `HEARTH_REALM_ID`), and
  throws `ConfigurationException` before sending anything when it is not set.
- **PHP SDK: an unreachable JWKS endpoint throws `JWKSFetchException`** (#635): a connection
  failure threw `NetworkException`, and a JWKS body that is not JSON threw a raw `JsonException`.
  Both now throw `JWKSFetchException`, with the original error as the previous exception, so one
  `catch (JWKSFetchException)` handles every JWKS outage.
- **TypeScript SDK: an unreachable JWKS endpoint throws `JWKSFetchError`** (#635): a refused
  connection or a timeout surfaced as the raw `fetch` error, a body that is not JSON as a
  `SyntaxError`, and a document without a `keys` array as a `jose` error. `JwksClient.verify()`
  and `HearthClient.verifyToken()` now throw `JWKSFetchError` for each, with the original error
  as its `cause`.
- **Backups carry the webhook subscriptions that deliver events** (#654): a backup exported the
  webhooks of a store that the webhook sender never read, and not the subscriptions made under
  `/admin/webhooks` or in the admin console. A restore lost every working webhook, with no error.
  The archive now has a `webhook_subscriptions.ndjson` member with each subscription and its
  signing secret, and a restore brings them back under their original IDs. A `webhooks.ndjson`
  member in an older archive is skipped and counted as `old webhooks`, because those webhooks never
  delivered. Archives made before this release do not hold the working subscriptions: after you
  restore one, create the webhooks again. `POST /admin/backup` and `POST /admin/backup/restore`
  answer `501` on a server without the webhook engine, which `hearth serve` always has.

### Security
- **Capped emails are audited** (#622): when the A-4 outbound volume shield or the A-50
  cross-realm cap stopped or flagged an email, the server only logged a warning. It now writes an
  `AbuseDetected` audit event in the sending realm, so a `security.abuse_detected` webhook
  receives it. The metadata has `guard` (for example `a4_email_hard_cap`), `flow`
  (`password_reset`, `verification`, `magic_link` or `password_email`) and `sent`, and no
  recipient address or realm count. At most one event is written per guard and realm in the
  guard's window.
- **A restore keeps each user's required actions, email verification and email codes** (#672):
  `hearth backup restore` re-created every user without its required actions, its email
  verification, its email-code second factor and its timestamps. After a restore, a forced
  password update set by an admin was gone, a user who used email codes as a second factor no
  longer had that factor, and every verified address was unverified. A restore now gives back
  each user as archived. Archives made by earlier versions already hold these fields.

## [4.6.10] — 2026-10-28

### Security
- **Role changes through the REST admin API are audited** (#620): assigning a role to a user or a
  group, removing a role assignment, and adding or removing an extra organization role through
  `/admin/*` wrote no audit event. The admin UI wrote one for the same changes. Each of these
  routes now writes `RoleAssigned` or `RoleRevoked` with the admin as the actor, the user or group
  as the resource, and the role, its scope and `via: api` in the metadata.
- **A delegated token is issued only with its audit record** (#621): an RFC 8693 token exchange
  issued the delegated token even when its `AgentDelegation` audit event failed to write. The
  exchange now fails with a server error and stores no delegation grant. An agent that the rate
  monitor suspends is now audited with actor `system` and `signal: agent_rate_limit`, and a
  suspension that fails is logged at `error`.

## [4.6.9] — 2026-10-28

### Security
- **Go SDK: `go-jose` 4.1.6** (#677): the Go SDK parses the JWKS that it fetches with `go-jose`,
  and a JWKS that holds RSA keys can cause a denial of service in `go-jose` 4.1.5 and older
  (GHSA-mgcc-cww5-fp2q). The SDK now requires 4.1.6. Update the SDK, or run
  `go get github.com/go-jose/go-jose/v4@v4.1.6` in your module.

## [4.6.8] — 2026-10-27

### Fixed
- **Webhooks made in the admin UI now receive events** (#617): the admin UI saved webhooks in a
  store that the webhook sender does not read, so they never received an event, and the UI did not
  list webhooks made through `/admin/webhooks`. Also, the create and edit forms answered `400`
  whenever an event box was ticked. The UI pages now use the same store as the REST API, and the
  forms accept any number of events. Webhooks made in the UI before this release never delivered:
  make them again. The create form now has the same rules as the REST API: a signing secret of at
  least 16 bytes, and the URL check that refuses private and reserved addresses. The edit form no
  longer shows the stored secret; leave the field blank to keep it.
- **`hearth rbac orphans purge` deletes only orphans** (#618): the command deleted every
  extra-permission grant in the system realm, whatever `--realm` said, and wrote no audit event.
  `list` showed the same wrong set. Both commands now find orphans with the rule of the startup
  orphan summary: an extra grant of a permission that `hearth.yaml` no longer declares, and an
  assignment of a role that is archived or no longer exists. `--realm` takes a realm UUID or name;
  without it, the commands check every realm. The purge writes a `UserPermissionRevoked` or
  `RoleRevoked` audit event (actor `cli`) for each orphan that it deletes.

## [4.6.6] — 2026-10-26

### Added
- **`storage.max_writes_in_flight`** (default `32`) and the metrics
  `hearth_storage_writes_in_flight`, `hearth_storage_write_permits` and
  `hearth_storage_writes_shed_total` (#596): the single-node write limit below.

### Fixed
- **A stalled disk no longer leaves hundreds of extra threads** (#596): on a single node, when
  the disk stopped completing syncs, each write that arrived waited and held its own thread, and
  the server kept those threads after the disk recovered. In one test run, a 9-second stall took
  the server from 148 to 523 threads. Now at most `storage.max_writes_in_flight` writes are in
  progress at once. A write over the limit is refused before it starts with `503`, `Retry-After`
  and `HEARTH_CLUSTER_UNAVAILABLE`, and nothing is written. Writes that wait at a backup export's
  barrier count toward the limit too.

### Security
- **zstd 0.14.3** (RUSTSEC-2026-0391, RUSTSEC-2026-0398, RUSTSEC-2026-0403,
  RUSTSEC-2026-0410): backup archives use zstd 0.14.3 (zstd-safe 8.2.0, zstd-sys 2.1.2).
  Hearth does not give zstd a borrowed context, read seekable archives, or build for
  WebAssembly, so three of the advisories do not apply. A restore and a signature check
  decompress the archive that they are given, so the fix for legacy frames (RUSTSEC-2026-0403)
  applies. The three zstd crates are now licensed BSD-3-Clause (`THIRD_PARTY_LICENSES`).

## [4.6.5] — 2026-10-26

### Fixed
- **Device-approval lockout history leaves memory after its cooldown** (#581): on
  `POST /ui/device`, a user's lockout history stayed in memory after the 7-day cooldown reset
  it. It now leaves memory. Lockouts and their escalation do not change.
- **Realm deletes and audit imports free their per-realm state** (#581): deleting a realm now
  also removes the realm's cached dummy password hash from memory. A finished import of audit
  events no longer keeps a lock in memory for its realm.
- **The start of a passkey ceremony examines only expired challenges** (#581): each passkey
  registration or sign-in start removes the expired pending challenges. Before, it examined
  every pending challenge of every realm.

## [4.6.4] — 2026-10-25

### Changed
- **Less memory per server thread** (#581): each thread's jemalloc cache now keeps freed objects
  of 4 KiB or less (jemalloc's default is 32 KiB), and on a single node a storage point read no
  longer hands its runtime worker's tasks to another thread. Under steady load the Tokio blocking
  pool keeps its threads, so their per-thread memory added up; `hearth_allocator_tcache_bytes`
  shows the cache part.

## [4.6.3] — 2026-10-24

### Security
- **Audit events only for realms that exist** (#581): the server's audit engine refuses an
  event whose realm does not exist, before it creates any per-realm state. Before, a request
  that named an unknown realm ID and reached an audit append (for example, a sign-in that an
  abuse guard challenged) could add a chain lock and an HMAC key in memory, and stored rows, for
  that ID. Nothing removed them. Events for the system realm and for existing realms do not
  change.
- **Per-realm DPoP state only for realms that exist** (#581): Hearth creates a realm's DPoP
  nonce secret, and records a DPoP proof's `jti`, only when the realm in the request exists. A
  request for an unknown realm gets the server-wide DPoP nonce, and a proof under an unknown
  realm is refused. Before, each unknown realm ID in a request could add an entry in memory and
  a stored row that nothing removed. The per-realm replay lock map now also keeps an entry only
  while a request holds the lock.

### Changed
- **Device approval forgets a day-old wrong-code count** (#581): on `POST /ui/device`, a
  user's count of wrong user codes below the lockout ceiling restarts from zero after 24 hours
  with no new wrong code, as it does after a correct code. Old counts also leave memory. Before,
  each count stayed until the user's next correct code. Lockouts and their escalation do not
  change.
- **A failure count below the lockout threshold is forgotten after 24 hours** (#581): a
  per-account count of wrong passwords or wrong MFA codes that has not reached the lockout
  threshold, with no new failure for 24 hours, is cleared in memory and in storage, as a
  successful sign-in clears it. Before, it stayed until the user's next successful sign-in, so
  memory grew with every account that ever had a wrong password. A count at the threshold does
  not change: after the lockout ends, the next wrong password locks the account again.

### Fixed
- **Session limit no longer keeps one lock per user** (#581): in a realm with
  `max_concurrent_sessions`, the lock that makes the session count and the new session atomic
  stayed in memory for every user who ever signed in. It now exists only while a sign-in holds
  it.

## [4.6.2] — 2026-10-24

### Security
- **tokio 1.53.3** (RUSTSEC-2026-0386): the server builds with tokio 1.53.3. The advisory is
  about `AsyncFd` constructors that accept a file descriptor the caller does not own. Hearth
  does not call `AsyncFd`, so no known path in Hearth reaches the flaw.
- **Go SDK: echo 4.16.1** (GHSA-9969-6676-49h5, GHSA-cxf3-9h37-7rr8, GHSA-f48p-c9v4-h7xv,
  GHSA-h7wr-284f-5qvc): the SDK's echo middleware (`hearth/echo`) requires
  `github.com/labstack/echo/v4` 4.16.1 or later, so an application that uses it gets the echo
  fixes. The SDK also builds and tests with go1.26.10.

## [4.6.1] — 2026-10-23

### Fixed
- **Writes no longer stall at the end of each compaction** (#445): the SST writer syncs the
  file every 4 MiB while it writes it, not only once at the end. One sync at the end sent a
  whole compaction output (up to ~1 GB in the steady-state memory test) to the disk at once,
  and writes waited behind it for up to seconds. Each waiting write kept a thread, so the
  server's thread count and memory grew at compactions and never went down.

## [4.6.0] — 2026-10-22

### Added
- **`hearth_allocator_tcache_bytes` on `/metrics`** (#445): the bytes of freed allocations that
  the allocator's thread caches keep for reuse. jemalloc counts them in
  `hearth_allocator_allocated_bytes`, so `allocated` minus this gauge is closer to the live heap.
  Absent where the other allocator gauges are absent (Windows).

## [4.5.1] — 2026-10-21

No changelog entries for this release. The [GitHub release](https://github.com/hearth-auth/hearth/releases/tag/v4.5.1) lists its commits.

## [4.5.0] — 2026-10-21

### Added
- **`heap-profile` cargo feature** (#445): a build with jemalloc's heap profiler, for memory
  soaks. With `prof:true` in `_RJEM_MALLOC_CONF`, the server writes a heap profile every
  `HEARTH_HEAP_PROFILE_INTERVAL_SECS` (default 900). Release builds and images do not include
  it.

## [4.4.0] — 2026-10-21

### Added
- **`hearth_allocator_*_bytes` on `/metrics`** (#445): the memory figures of the server's
  allocator (jemalloc), read at each scrape: `allocated`, `active`, `resident`, `metadata` and
  `retained`. Next to the process RSS, they tell live heap apart from memory the allocator keeps
  after the server frees it. The gauges are absent on Windows, where the server keeps the
  system allocator.

## [4.3.1] — 2026-10-21

### Security
- **TLS certificate checks reject the distrusted emSign intermediates** (RUSTSEC-2026-0381,
  RUSTSEC-2026-0382). The private keys of these intermediate certificates are public, so a
  certificate path through them proves nothing. `rustls-webpki` 0.103.16 rejects such paths.
  `webpki-roots` 1.0.10 removes the `emSign ECC Root CA - G3` root from the trust store of
  Hearth's outbound HTTPS and SMTP connections (federation, webhooks, email, OTLP export).

## [4.3.0] — 2026-10-19

### Added
- **`hearth_storage_hot_tier_bytes` and `hearth_storage_block_cache_bytes` on `/metrics`**
  (#445): the memory the two storage caches hold. The hot tier's figure is its tables plus its
  cached keys and values; the block cache's is the bytes it charges against
  `storage.block_cache_bytes`. Both caches stop at their capacity, but the default hot tier can
  take days to fill, and its tables grow in steps. With these gauges, memory that a filling
  cache holds is told apart from a leak.

## [4.2.4] — 2026-10-17

### Fixed
- **`POST /admin/users/import` no longer stops every write when several imports run at the
  same time (#536).** In 4.2.3 an import could wait for a write that only its own fsync makes
  durable. It then waited for ever, every other write of the server waited for it, and the
  server did not stop on `SIGTERM`. Eight concurrent 10,000-user requests caused this in less than
  30 seconds. One import on a server with other write load can also cause it: upgrade from 4.2.3
  before you import users.

## [4.2.3] — 2026-10-17

### Fixed
- **The expiry sweep keeps up under sustained sign-in load (#536).** It deleted expired rows one
  at a time, and each delete waited for its own fsync. On a cloud disk that capped it at about a
  hundred deletes a second, fewer than a busy server expires. Expired grant families, sessions and
  single-use markers then built up on disk, and in the hot tier, without a limit. The sweep now
  deletes each chunk of up to 512 expired rows in one durable write. Its log line also reports the
  single-use markers and the total.
- **`POST /admin/users/import` no longer times out on large requests (#536).** Each user waited
  for two fsyncs, so a request with 10,000 users (the documented maximum) ran past the 30-second
  request timeout on a cloud disk. The client got a `504` while the server went on importing, and
  a retry failed with "email exists". Each user's rows and audit event are now one write, and the
  writes of up to 64 users share one fsync.

## [4.2.2] — 2026-10-16

### Changed
- **The Linux and macOS binaries allocate through jemalloc (#445).** Under sustained load, glibc's
  malloc kept the pages that live objects pinned in its arenas, and Hearth's resident memory crept
  up for hours while its live data stayed bounded. jemalloc returns freed pages to the system a
  few seconds after they are freed. The Windows binary keeps the system allocator.
  `MALLOC_ARENA_MAX` and the glibc arena cap now apply only to the C libraries that Hearth links,
  such as zstd. In the arm64 Linux binary and image, jemalloc is built for 64 KiB pages, so it
  runs on arm64 kernels with 4 KiB or 64 KiB pages.

## [4.2.1] — 2026-10-15

### Security
- **rustls 0.23.46** fixes four advisories in the TLS library: RUSTSEC-2026-0346 (`Debug` output of
  client session values showed TLS secrets), RUSTSEC-2026-0347 (application data after an ECH
  rejection went to the outer server), RUSTSEC-2026-0348 (Brotli certificate decompression could
  allocate up to 1 GiB before authentication) and RUSTSEC-2026-0349 (an unauthenticated
  ServerHello could downgrade later connections to classical key exchange).

## [4.2.0] — 2026-10-14

### Added
- **`POST /admin/users/{id}/password-email`: let a user choose a password.** An application that
  creates users through the admin API or SCIM can now email the user a single-use link. A user
  with no password gets the `welcome` email with a set-password link; a user with a password gets
  the reset email. The response names the kind (`PASSWORD_EMAIL_KIND_SETUP` or
  `PASSWORD_EMAIL_KIND_RESET`). It needs `hearth.users.admin` and the admin ceiling, and shares the
  reset limit (3 per address per 15 minutes) and the outbound email caps. The SDKs add
  `sendPasswordEmail` (TypeScript, PHP), `SendPasswordEmail` (Go) and `send_password_email`
  (Python).
- **`realms.<name>.auth.token.set_password_token_ttl`** (default `72h`, capped at `7d` unless
  `allow_unsafe_ttl: true`): the lifetime of the set-password link. A reset link keeps
  `password_reset_token_ttl` (default `30m`).
- **A built-in `welcome` email template** with the `{{set_password_url}}` and `{{user_email}}`
  placeholders. The `welcome` kind of `email_templates` existed, but Hearth never sent it.

### Changed
- **The console's "Send reset email" and bulk "Send invite" actions send the welcome email to a
  user with no password**, with the 72-hour set-password link, instead of a 30-minute reset link.
  They now also apply the outbound email caps (A-4, A-50). The reset page says "Set your password"
  for a set-password link.

## [4.1.0] — 2026-10-14

### Added
- **SCIM 2.0 under the realm path, `/realms/{realm_name}/scim/v2`** (OpenSpec `scim-realm-path`):
  the path selects the realm, so an IdP needs only this base URL and a bearer token. Okta and
  Entra ID can now provision without a custom `X-Realm-ID` header or a proxy that adds one. The
  realm path takes the realm's SCIM provisioning token or an admin token of the realm, and keeps
  the DPoP sender constraint. An `X-Realm-ID` that names another realm is `400`
  (`realm_mismatch`); an unknown realm name is `404`. `meta.location` and the `Location` header
  use the base URL the request used. `/scim/v2` with `X-Realm-ID` still works. The SCIM guide now
  recommends the realm path.

## [4.0.0] — 2026-10-14

### Changed
- **BREAKING: entity IDs are bare UUIDs everywhere.** A user's access, refresh and ID tokens
  carry `sub` = the user's bare UUID, the same `id` that the admin API and SCIM return. Before,
  `sub` was `user_<uuid>`, so an application could not match a token with the user record it
  provisioned. `sid`, `tid` and `oid` are bare UUIDs too, and so are the back-channel logout
  token's `sub` and `sid`, the agent API's `agent_id`, audit records, the pre-token webhook
  payload and the backup manifest's `realm_id`. A client's own token (`client_credentials`,
  JWT-bearer) keeps `sub` = `client_<uuid>`, and an agent's token keeps `sub` = `agt_<uuid>`, so
  `sub` still tells a user from a client or an agent. Hearth still accepts the prefixed forms
  wherever it reads an ID, so a token issued before the upgrade stays valid until it expires.
  Delegation grants stored before the upgrade no longer show in the user's consent list and
  expire on their own.
- **BREAKING (Go SDK): the module path is `github.com/hearth-auth/hearth/sdks/go/v4`.** The SDKs
  move to 4.0 with the server, and Go installs a v4 release only from a `/v4` module path. Change
  each import from `.../sdks/go/v3/...` to `.../sdks/go/v4/...`.

## Older releases

The notes for releases 1.0.0 to 3.5.13 (2026-06-21 to 2026-10-14) are not in this file. Read
them in [CHANGELOG.md at `53550749`](https://github.com/hearth-auth/hearth/blob/53550749a806b7fc896316ad2b2fa2c592c0a576/CHANGELOG.md#101--3513--2026-06-23-to-2026-10-14).
Each release also has a git tag (`v1.0.0` to `v3.5.13`).
