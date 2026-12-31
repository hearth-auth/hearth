# Passwordless — Examples 7–9

`hearth.yaml` snippets for magic-link and passkey authentication flows.
Return to the [example index](./index.md) for a full list of all examples.

---

## Example 7 — Magic link only

**Audience:** operators building consumer apps where password friction hurts conversion, or
internal tools where phishing resistance matters more than convenience.

```yaml
email:
  transport: smtp
  from: "Auth <auth@example.com>"
  smtp:
    host: "smtp.example.com"
    port: 587
    encryption: starttls          # none | starttls | tls
    username: "${SMTP_USERNAME}"
    password: "${SMTP_PASSWORD}"

oidc:
  issuer: "https://auth.example.com"

onboarding:
  base_url: "https://auth.example.com"  # used in magic-link URLs sent via email

realms:
  default:
    auth:
      allowed_auth_methods:
        - magic_link
      registration:
        mode: open
```

- `email` must be configured with a real transport; magic links cannot be delivered via the
  default `log` transport in production.
- MFA is required by default, and a magic link does not satisfy MFA. Users in this realm must
  also prove a passkey or TOTP. Set `auth.mfa_required: false` to opt out. Startup then logs a
  `WARN` that names the realm.
- `onboarding.base_url` (or `oidc.issuer`) is used to construct the clickable link in emails.
- Users who previously had passwords can no longer log in with them once `allowed_auth_methods`
  excludes `password`. Password links that were mailed before stop working too.
- The sign-in page asks only for the email address and mails the link. After the link is opened,
  the person continues in the application that sent them.

---

## Example 8 — Passkey / WebAuthn only

**Audience:** operators building high-assurance applications where phishing-resistant
authentication is required (FIDO2 / WebAuthn Level 2).

```yaml
oidc:
  issuer: "https://auth.example.com"

realms:
  default:
    auth:
      allowed_auth_methods:
        - passkey
      registration:
        mode: open
```

- Restricting `allowed_auth_methods` to `[passkey]` disables all other login methods for this
  realm, sign-in through a provider included (add `federation` to keep it); Hearth will reject password and magic-link login attempts with `401`.
- To require user verification or a resident key, set `webauthn_user_verification` and
  `webauthn_resident_key` under `realms.<name>.auth` (or under `auth` for all realms).
- A new person proves their email address and then sets up a passkey, before the first session
  starts. An invitation does this, and so does the **Set-password email** of the console
  (`POST /admin/users/{id}/password-email`): in this realm the mail opens the passkey set-up and
  asks for no password. Both need a working `email` transport.
- A person who loses their only passkey cannot get back in by email alone: "Forgot password?" is
  not offered. An administrator removes the lost passkey and sends the set-up mail again.

---

## Example 9 — Combined passwordless (magic link + passkey)

**Audience:** operators who want a fully passwordless experience with a fallback for users whose
device does not support passkeys.

```yaml
email:
  transport: smtp
  from: "Auth <auth@example.com>"
  smtp:
    host: "smtp.example.com"
    port: 587
    encryption: starttls
    username: "${SMTP_USERNAME}"
    password: "${SMTP_PASSWORD}"

oidc:
  issuer: "https://auth.example.com"

onboarding:
  base_url: "https://auth.example.com"

realms:
  default:
    auth:
      allowed_auth_methods:
        - magic_link
        - passkey
      registration:
        mode: open
```

- The sign-in page offers both: a form that mails a sign-in link, and a passkey button when the
  browser supports passkeys.
- `password` is omitted from `allowed_auth_methods`, so password auth is disabled.
- Ensure `email` is configured — magic link delivery fails silently with the `log` transport.

---
