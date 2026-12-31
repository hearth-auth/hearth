# Required Actions — Operator Guide

**Audience:** Operators who need to force users to complete a specific action — verify their email, change their password, enroll an authentication factor, or fill in missing details — before they can obtain tokens or use the application.

---

## What required actions are

A **required action** is a user-level gate on authentication and token issuance. You assign one or more pending actions to a user; the next time they authenticate, Hearth intercepts the flow and presents an interstitial page for each action in priority order. Once all actions are completed, the original authentication flow continues normally.

**Enforcement scope:**

| Flow | Enforcement |
|---|---|
| OIDC authorization code (`GET /realms/{realm}/authorize`) | Intercepted via browser redirect to the interstitial page |
| Sign-in page of Hearth (`/ui/login`, `/ui/realms/{realm}/login`) | Intercepted in the same way |

Required actions are stored on the user record in the `required_actions` array and cleared individually when each action is completed. All pending actions must be cleared before a full access token is issued.

---

## Action types

Five action types are supported. Values are SCREAMING_SNAKE_CASE strings in the JSON API.

| Wire value | When to use | Auto-injected? |
|---|---|---|
| `VERIFY_EMAIL` | User must click a verification link sent to their registered email address. The link also works in another browser or on another device: it verifies the address there, and the sign-in continues in the first browser when the user reloads the page. | No — assign explicitly. |
| `UPDATE_PASSWORD` | User must set a new password, or the first one if the user has none. The current password is refused as the new one. Use after an admin-initiated credential reset or a forced rotation policy. | Yes, at a sign-in with a password older than the realm's `password_policy.max_age_days`. Otherwise assign explicitly. |
| `ENROLL_MFA` | User must enroll a second factor: TOTP, or a passkey. The person chooses when the realm offers both; with `webauthn_required`, or where TOTP is not offered, it is a passkey. | Yes — injected when the realm, an organization of the user, the client or a role in `mfa_required_roles` requires MFA and the user has no passkey or TOTP. A user who signs in with a password and email OTP in such a realm also gets it: email OTP does not satisfy MFA. Also injected when the realm sets `webauthn_required` and the user has no passkey (see [Passkey enrolment during login](#passkey-enrolment-during-login)), and after a sign-in from an invitation or a set-up mail in a realm that allows only passkeys. |
| `ENROLL_EMAIL_OTP` | User must enable email one-time codes as a second factor. | Yes — injected when the realm's `mfa_methods` includes `email_otp` and the user has not enabled it. A sign-in by magic link does not get it: a code sent to the same mailbox adds nothing. A user whose codes an administrator turned off does not get it either: see [Turn off email codes for one user](#turn-off-email-codes-for-one-user). |
| `COMPLETE_PROFILE` | User must fill in the required attributes that they lack and that the realm marks with `ask_user`. | Yes, when an account is created without such a value. An existing user gets it only when you assign it. See [Ask the user for a value](configuration-reference.md#ask-the-user-for-a-value). |

`ENROLL_PHONE_OTP` was removed in Hearth 3.0.0 with SMS one-time codes; the API refuses it as an unknown action. A stored user that still carries it loads with the action dropped.

---

## Execution priority

When a user has multiple pending actions, Hearth presents interstitials in a fixed order. A user cannot skip an earlier action by completing a later one — the priority gate is enforced at every step.

| Priority | Action |
|---|---|
| 1 (first) | `VERIFY_EMAIL` |
| 2 | `UPDATE_PASSWORD` |
| 3 | `ENROLL_MFA` |
| 4 | `ENROLL_EMAIL_OTP` |
| 5 (last) | `COMPLETE_PROFILE` |

The `VERIFY_EMAIL` page sends its mail when it is opened, at most once an hour. The button on the page sends another one, at most three mails an hour in total.

---

## Turn off email codes for one user

A user who cannot receive the codes, for example because the mailbox is gone, cannot finish a sign-in
with a password. On the user's page in the admin console, **Turn off e-mail codes** stops the codes for
this user only. The realm's `mfa_methods` stay as they are, Hearth does not ask this user to enroll
the codes again, and the audit log gets an `mfa_disabled` event with the administrator as the actor
and `method: email_code`.

- Without the codes and without another second factor, the password alone signs the user in.
- To ask for the codes again, assign the user the action `ENROLL_EMAIL_OTP`.
- The button is missing when the realm does not use email codes, or the user's codes are off already.

---

## Assign required actions to a user

`PATCH /admin/realms/{realm_id}/users/{user_id}/required-actions`

`<admin-token>` is an access token of an administrator of the realm. With a
[system-realm token](./clustering.md#system-realm-tokens), send
`X-Realm-ID: 00000000-0000-0000-0000-000000000000` instead of the realm's ID.

The body takes an `add` list and a `remove` list. Only the listed actions are modified — omitted actions are unchanged. Duplicates in `add` are silently ignored.

**Assign `VERIFY_EMAIL` and `UPDATE_PASSWORD`:**

```bash
curl -X PATCH https://auth.example.com/admin/realms/<realm-id>/users/<user-id>/required-actions \
  -H "Authorization: Bearer <admin-token>" \
  -H "Content-Type: application/json" \
  -H "X-Realm-ID: <realm-id>" \
  -d '{"add": ["VERIFY_EMAIL", "UPDATE_PASSWORD"], "remove": []}'
```

**Remove a single action without touching others:**

```bash
curl -X PATCH https://auth.example.com/admin/realms/<realm-id>/users/<user-id>/required-actions \
  -H "Authorization: Bearer <admin-token>" \
  -H "Content-Type: application/json" \
  -H "X-Realm-ID: <realm-id>" \
  -d '{"add": [], "remove": ["VERIFY_EMAIL"]}'
```

**Response (200 OK):** The updated user object, including the new `required_actions` array.

**Error responses:**

| Status | Body | Cause |
|---|---|---|
| `400` | `{"error": "unknown action type: <action>"}` | Unknown or misspelled action string |
| `401` | — | Missing or invalid admin token |
| `404` | `{"error": "not found", "error_code": "HEARTH_NOT_FOUND"}` | User or realm UUID not found |

Every assignment and removal emits an audit event (`RequiredActionAssigned` / `RequiredActionRemoved`) tagged with the admin user ID.

---

## Set realm-level defaults

New users created in a realm automatically inherit a default required-actions list. This is useful for enforcing email verification on all self-registered accounts.

Set the list in `hearth.yaml`, then restart or reload Hearth:

```yaml
realms:
  my-realm:
    auth:
      default_required_actions: [VERIFY_EMAIL]
```

The change affects only users created **after** it — existing users are not modified.

---

## How the OIDC authorization code flow is intercepted

When a user with pending required actions visits the authorization endpoint:

1. `GET /realms/{realm}/authorize?client_id=...&response_type=code&...`
2. Hearth intercepts and issues a `302` redirect to `/required-action/{first_action}` (lowest priority number first).
3. A required-action cookie (`hearth_ra_session`) is set. This cookie carries the pending actions list and the original OAuth state, so the flow can resume after all actions are completed.
4. The user completes each action via the interstitial page. After each completion, Hearth redirects to the next pending action.
5. Once all actions are cleared, Hearth resumes the original authorization request and issues the authorization code as normal.

**Interstitial page URLs:**

| Action | Interstitial path |
|---|---|
| `VERIFY_EMAIL` | `/required-action/VERIFY_EMAIL` |
| `UPDATE_PASSWORD` | `/required-action/UPDATE_PASSWORD` |
| `ENROLL_MFA` | `/required-action/enroll-mfa` |
| `ENROLL_EMAIL_OTP` | `/required-action/ENROLL_EMAIL_OTP` |
| `COMPLETE_PROFILE` | `/required-action/COMPLETE_PROFILE` |

These pages are served by the Hearth browser UI. They require the `hearth_ra_session` cookie to be present; direct requests without the cookie are rejected. A step ends after 15 minutes; a page that is opened later leads to the sign-in page of the realm. Every form on them carries a token bound to that cookie, and a submission without it is refused (`403`).

An enrolment or verification action the user has **already satisfied** when its page is reached — TOTP or a passkey for `ENROLL_MFA`, email OTP for `ENROLL_EMAIL_OTP`, a verified address for `VERIFY_EMAIL`, no missing value for `COMPLETE_PROFILE` — is recorded as completed (`RequiredActionAutoCleared` audit event), removed from the account, and the login continues. An enrolment that the realm's `mfa_methods` does not allow is cleared the same way (reason `method_not_offered`), unless the login requires MFA and the realm offers neither TOTP nor passkeys; then the page answers `409`. A user who holds a TOTP or passkey that the realm no longer offers, and who has not used it in this sign-in, is asked for it once before `ENROLL_MFA` shows the set-up.

A user who signed in with a password and holds no TOTP and no passkey first enters a code that Hearth mails to the address of the account, at `/required-action/enroll-mfa/mailed-code`. So a first password that somebody else knows or guesses is not enough to set up the second factor of the account. Hearth does not ask when:

- the user signed in with a mailed link, a provider, or a password and a mailed code;
- the user opened the link of `VERIFY_EMAIL` in the browser that is signing in;
- the server delivers no mail (`email.transport: log`), or the provider gave no address for the account.

When `ENROLL_EMAIL_OTP` is also pending, it comes first, and its code is enough for both. The account page asks for the same code once in a session, also when the user opened the link of `VERIFY_EMAIL` on the way to an application and had no enrolment to do there.

When the enrolment is part of an authorization request, the new factor counts for that request: the ID token's `amr` names it, and the browser gets a new session that records it.

### The page for missing details

`COMPLETE_PROFILE` shows one field for each attribute that the realm marks with both `required` and `ask_user` and that the user has no value for. It shows the attribute's `label` and `description`, and a list for `enum` and `boolean`. The answers are stored together with the removal of the action. Hearth ignores every other field in the form, and does not change a value that the user already has. The audit log records `UserUpdated` and `RequiredActionCompleted`, without the values.

The action also ends when an administrator, SCIM or the API supplies every missing value.

### Passkey enrolment during login

A user who is already signed in can reach these pages from an app or a device approval. Hearth then starts every action except `VERIFY_EMAIL` only within 5 minutes after a sign-in that proved the second factor the user holds. Otherwise the user signs in again first and comes back to the app or the device page. This also works for an app that used a signed or a pushed authorization request.

In a realm with `webauthn_required: true`, a user who has no passkey is not locked out: after the password and any second factor they already hold, `/required-action/enroll-mfa` asks them to register a passkey on the spot.

- The registration requires **user verification** (a PIN, fingerprint or face on the authenticator), whatever the realm's `webauthn_user_verification` setting. A security key that proves presence only is refused, because it could never satisfy the realm.
- The relying-party ID and origin are pinned to Hearth's public origin, exactly as for registration on the account page.
- The registration challenge is single-use and bound to the required-action session that asked for it.
- On success the action is recorded as completed and the login continues. A browser login's session records the passkey as the second factor proved (`ProvedWebAuthn`), which is what `webauthn_required` demands.
- The realm must offer passkeys: if its `mfa_methods` list is set and does not include `webauthn`, the page answers `409` explaining that passkeys must be enabled.

In every other realm a passkey is an offer, not a required action. After the last required action, a user without a passkey sees a page with "Create a passkey" and "Not now". See [Passkey prompt after a sign-in](configuration-reference.md#passkey-prompt-after-a-sign-in).


---

## Read pending actions on a user

Call `GET /admin/users/{id}`. There is no separate read endpoint for required actions — they are part of the user record. The `required_actions` field is present when non-empty:

```json
{
  "id": "<uuid>",
  "email": "alice@example.com",
  "display_name": "Alice Example",
  "status": "USER_STATUS_ACTIVE",
  "required_actions": ["VERIFY_EMAIL", "UPDATE_PASSWORD"]
}
```

When `required_actions` is empty or absent, the user has no pending gates.

---

## Keycloak → Hearth mapping

Operators migrating from Keycloak will find this feature conceptually identical. The main differences are in the API shape.

| | Keycloak | Hearth |
|---|---|---|
| **Concept** | Required Actions | Required Actions |
| `UPDATE_PASSWORD` | `UPDATE_PASSWORD` | `UPDATE_PASSWORD` |
| `VERIFY_EMAIL` | `VERIFY_EMAIL` | `VERIFY_EMAIL` |
| MFA enrollment | `CONFIGURE_TOTP` | `ENROLL_MFA` (covers TOTP and WebAuthn) |
| **Admin assignment API** | `PUT` on the user resource — `requiredActions` field replaces the full list | `PATCH /admin/realms/{realm_id}/users/{user_id}/required-actions` — diff model with explicit `add`/`remove` |
| **Realm defaults** | Admin UI → Authentication → Required Actions tab | `auth.default_required_actions` of the realm in `hearth.yaml` |

> **Diff model vs. replace model:** Keycloak's `requiredActions` replaces the entire list in one PUT. Hearth uses an explicit `add`/`remove` diff to prevent race conditions when concurrent admin operations modify the same user. Migration scripts that set `requiredActions` directly should be converted to send only the delta against the current state.
