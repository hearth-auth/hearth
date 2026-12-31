# How to Configure Federation and Social Login

**Reader:** operators deploying Hearth who want to let users log in via an external identity
provider (Google, GitHub, Apple, a generic OIDC provider, or a SAML 2.0 IdP).

**What you need:** shell access to `hearth.yaml`, a running Hearth instance, and credentials
from the upstream IdP you are connecting.

---

## How federation works in Hearth

Federation in Hearth is **config-as-code**. Identity provider connectors are declared in
`hearth.yaml` under `realms.<name>.federation.providers` and reconciled into storage at
startup. The Admin UI **Identity Providers** page is **read-only** — you can inspect active
providers there, but you cannot add, edit, or delete them through the UI.

To change federation configuration:

1. Edit `hearth.yaml`.
2. Restart Hearth (`systemctl restart hearth`) or send `SIGHUP` to hot-reload without
   dropping existing connections:

   ```bash
   kill -HUP $(pidof hearth)
   ```

> **Keycloak operators:** in Keycloak you manage federation connectors interactively in the
> Admin Console. In Hearth that workflow moves to `hearth.yaml`, giving you a declarative,
> version-controllable source of truth. The mental-model shift is: Keycloak's **Identity
> Providers** UI → Hearth's `federation.providers` YAML block.

> **Auth0 operators:** Auth0's **Connections** (Social/Enterprise) map to
> `realms.<name>.federation.providers`. The connection slug in Auth0 becomes the provider key
> in Hearth, which also becomes the `?idp=` URL parameter on the login page.

### Login URL structure

When Hearth is configured with one or more providers, the login page renders a button for each
provider: "Sign in with" and the `display_name` of the provider. Without a `display_name` it is
`Google`, `Apple` or `GitHub` for these types, and the provider key for `oidc` and `saml`. The URL
that initiates federation is:

| Realm type | URL |
|---|---|
| Default realm | `https://auth.example.com/ui/federation/begin?idp=<name>` |
| Named realm | `https://auth.example.com/ui/realms/<realm>/federation/begin?idp=<name>` |

These addresses work for every provider type, SAML included. The buttons also appear on the
registration page when anyone may register. After the sign-in, the user returns to the app they
came from. If they cancel at the provider, or the sign-in fails, they return to the realm's login
page, which says what happened and still knows the app. A SAML address answers a caller that does
not accept `text/html` with a JSON error instead.

After the upstream IdP completes authentication it redirects back to the Hearth callback:

| Redirect URI to register at the IdP |
|---|
| `https://auth.example.com/ui/realms/<realm>/federation/callback/<name>` |

Substitute `auth.example.com` with your `onboarding.base_url` (without it, Hearth uses
`oidc.issuer`), `<realm>` with the realm the
connector is declared under, and `<name>` with its provider key.

> **The callback URI is always realm-scoped**, including on single-realm
> deployments. Hearth sends exactly this string as `redirect_uri`, and upstream
> IdPs compare it byte-for-byte against what you registered. The admin Identity
> Provider page — `/ui/admin/realms/<realm>/identity-providers/<id>` — prints
> the exact value to paste, built from the same code that transmits it.
>
> **Each provider has its own callback URI.** `<name>` is the provider key. An answer that
> arrives at the address of another provider is refused, so one provider cannot pass on a code
> that was issued by another. If you registered the address without the provider key, register
> the new one when you upgrade, or federated logins fail with `redirect_uri_mismatch`.

### What Hearth must be able to reach

With every type except `saml`, Hearth itself calls the provider: `token_endpoint`, `jwks_uri` and
`userinfo_endpoint`, and for GitHub its API. These addresses must be `https`. Without a setting, they
must also be public addresses with a certificate from a public certificate authority. For a provider
in your own network, see [A provider inside your own network](#a-provider-inside-your-own-network).
SAML is not affected, because there only the browser talks to the provider.

Hearth reads no roles and no groups from a provider. A new account has no roles; an administrator
assigns them, or [SCIM](scim-provisioning.md) puts the user into groups.

---

## Setting up Google Sign In

**Use case:** consumer or Google Workspace apps where users sign in with their Google account.

### Step 1 — Create the Google OAuth client

1. Open [Google Cloud Console → APIs & Services → Credentials](https://console.cloud.google.com/apis/credentials).
2. Click **Create Credentials → OAuth client ID**.
3. Application type: **Web application**.
4. Under **Authorized redirect URIs**, add:
   - `https://auth.example.com/ui/realms/<realm>/federation/callback/google`
5. Copy the **Client ID** and **Client secret**.

### Step 2 — Add to hearth.yaml

```yaml
oidc:
  issuer: "https://auth.example.com"

realms:
  default:
    federation:
      link_existing_accounts: confirm   # safe default — see Account-Linking Policy below
      providers:
        google:
          type: google
          client_id:     "${GOOGLE_CLIENT_ID}"
          client_secret: "${GOOGLE_CLIENT_SECRET}"
```

The provider key (`google`) becomes the `?idp=` value in login URLs. The button on the login page
says "Sign in with Google"; `display_name` replaces the word `Google`.

### Step 3 — Restart or SIGHUP

```bash
kill -HUP $(pidof hearth)
# Verify the provider loaded:
curl -si "https://auth.example.com/ui/federation/begin?idp=google" | grep -i location
# Expect: an address at accounts.google.com
```

---

## Setting up GitHub OAuth

**Use case:** developer tools, open-source portals, or any app where the user base uses GitHub.

> **Protocol note:** GitHub implements OAuth 2.0 but not OIDC. It has no ID token. Hearth
> handles this automatically — the `type: github` preset calls GitHub's `/user` and
> `/user/emails` endpoints instead of reading an ID token.

### Step 1 — Create the GitHub OAuth app

1. Open **GitHub → Settings → Developer settings → OAuth Apps → New OAuth App**.
2. Set **Authorization callback URL** to:
   - `https://auth.example.com/ui/realms/<realm>/federation/callback/github`
3. Copy the **Client ID** and generate a **Client secret**.

### Step 2 — Add to hearth.yaml

```yaml
oidc:
  issuer: "https://auth.example.com"

realms:
  default:
    federation:
      link_existing_accounts: confirm
      providers:
        github:
          type: github
          client_id:     "${GITHUB_CLIENT_ID}"
          client_secret: "${GITHUB_CLIENT_SECRET}"
```

### Step 3 — Restart or SIGHUP

```bash
kill -HUP $(pidof hearth)
```

> **Account-linking note:** GitHub's public profile email (`/user` endpoint) is not
> guaranteed to be verified. Hearth enforces this at the federation layer: the `/user.email`
> field is only accepted as the federated email when it also appears as a verified entry in
> the user's `/user/emails` list. Unverified addresses are discarded, not marked verified.
> Still keep `link_existing_accounts: confirm` (the default) or `disabled`: with `auto`, a
> taken-over GitHub account opens the Hearth account with the same address.

---

## Microsoft Entra ID (Azure AD)

Hearth refuses `type: microsoft` when it reads the configuration, because sign-in with Microsoft
is not tested yet. A `type: oidc` provider with the endpoints of your own tenant is accepted, but
it is not tested with Entra ID either:

```yaml
realms:
  default:
    federation:
      providers:
        azure:
          type: oidc
          allow_new_users: true    # staff get an account at their first sign-in
          display_name: "Microsoft (Contoso)"
          issuer: "https://login.microsoftonline.com/${AZURE_TENANT_ID}/v2.0"
          authorization_endpoint: "https://login.microsoftonline.com/${AZURE_TENANT_ID}/oauth2/v2.0/authorize"
          token_endpoint: "https://login.microsoftonline.com/${AZURE_TENANT_ID}/oauth2/v2.0/token"
          jwks_uri: "https://login.microsoftonline.com/${AZURE_TENANT_ID}/discovery/v2.0/keys"
          client_id:     "${AZURE_CLIENT_ID}"
          client_secret: "${AZURE_CLIENT_SECRET}"
```

Use the ID of your tenant, never `common`: Entra ID signs with the ID of the user's tenant as the
issuer, and Hearth compares the issuer exactly.

**Entra ID does not say that an address is verified.** It sends no `email_verified`, so with this
set-up a new person has to confirm the address by email first, and a person who already has an
account with that address (for example from SCIM) cannot sign in through Entra ID. If your tenant
alone hands out the addresses, use a [SAML provider](#setting-up-saml-federation-hearth-as-sp) with
`trust_asserted_email: true` instead: with it, both work.

---

## Setting up Apple Sign In

**Use case:** iOS/macOS apps and web apps that require "Sign in with Apple".

### Step 1 — Create an Apple Services ID

1. Open **Apple Developer Portal → Certificates, Identifiers & Profiles → Identifiers**.
2. Create a new **Services ID** (type: Services).
3. Under the Services ID, enable **Sign in with Apple** and add the redirect URI:
   - `https://auth.example.com/ui/realms/<realm>/federation/callback/apple`
4. Note your **Services ID** (this is `client_id`).

### Step 2 — Download the Sign in with Apple key

Apple does not accept a static `client_secret`: every token-endpoint call must present a
short-lived ES256 JWT signed with your Apple private key. **Hearth generates that assertion
itself on each login** — you supply the key material, not the JWT, so there is nothing to
regenerate before an expiry.

1. In the Apple Developer Portal, go to **Keys → +** and enable **Sign in with Apple**.
2. Download the `.p8` file. Apple lets you download it exactly once.
3. Note the **Key ID** shown next to the key and your 10-character **Team ID**.

```bash
export APPLE_TEAM_ID="A1B2C3D4E5"
export APPLE_KEY_ID="ABCDE12345"
export APPLE_PRIVATE_KEY_PEM="$(cat AuthKey_ABCDE12345.p8)"
```

### Step 3 — Add to hearth.yaml

```yaml
oidc:
  issuer: "https://auth.example.com"

realms:
  default:
    federation:
      providers:
        apple:
          type: apple
          client_id:             "${APPLE_CLIENT_ID}"          # your Services ID
          apple_team_id:         "${APPLE_TEAM_ID}"
          apple_key_id:          "${APPLE_KEY_ID}"
          apple_private_key_pem: "${APPLE_PRIVATE_KEY_PEM}"    # the .p8 contents
```

All three `apple_*` fields are required for `type: apple`; Hearth refuses to start and names
the missing one. `client_secret` is ignored for Apple connectors.

> Apple returns the authorization response as a cross-site `POST`
> (`response_mode=form_post`) rather than a redirect, so the callback route must be reachable
> over **HTTPS** — the browser will not send Hearth's state-binding cookie to an `http://`
> origin on that request.

---

## Setting up a generic OIDC provider (Okta, PingFederate, etc.)

**Use case:** connecting to an enterprise IdP that speaks OIDC Core 1.0 but is not one of the
built-in presets.

### Step 1 — Register a client at the IdP

In your IdP's admin console, create an OAuth client / application with:
- **Grant type:** Authorization Code with PKCE
- **Redirect URI:** `https://auth.example.com/ui/realms/<realm>/federation/callback/<name>`

Collect: **Client ID**, **Client secret**, and the four well-known URLs (issuer, authorization
endpoint, token endpoint, JWKS URI). Most OIDC providers publish these at
`<issuer>/.well-known/openid-configuration`.

The IdP must sign the ID token with **RS256**: Hearth refuses every other algorithm. If the IdP is
another Hearth, set `id_token_signed_response_alg: RS256` on the application there. The ID token must
also carry the claims that Hearth reads (`email`, `email_verified`, `name`).

### Step 2 — Add to hearth.yaml

```yaml
oidc:
  issuer: "https://auth.example.com"

realms:
  default:
    federation:
      link_existing_accounts: confirm
      providers:
        okta:
          type: oidc
          display_name: "Okta"
          allow_new_users: true    # staff get an account at their first sign-in
          issuer:                 "https://your-domain.okta.com"
          authorization_endpoint: "https://your-domain.okta.com/oauth2/v1/authorize"
          token_endpoint:         "https://your-domain.okta.com/oauth2/v1/token"
          jwks_uri:               "https://your-domain.okta.com/oauth2/v1/keys"
          client_id:     "${OKTA_CLIENT_ID}"
          client_secret: "${OKTA_CLIENT_SECRET}"
          # Optional: these three are the default.
          scopes:
            - openid
            - email
            - profile
```

For **PingFederate**, substitute Ping's base URL for `your-domain.okta.com` above.

> `type: oidc` requires all four endpoint fields (`issuer`, `authorization_endpoint`,
> `token_endpoint`, `jwks_uri`). For presets (`google`, `apple`, `github`)
> these are inferred and do not need to be supplied.

**Details that the ID token leaves out.** Many providers send the address and the name only from
their userinfo endpoint. Set `userinfo_endpoint`, and Hearth asks there when the ID token has no
`email`, `email_verified`, `name`, or claim that `claim_mappings` names. An answer adds what is
missing and never replaces what the signed ID token says. If the endpoint fails, or answers about
another user (`sub`), Hearth does not use the answer. The sign-in is then refused if the address, or
the claim that `claim_mappings` names for `email` or `sub`, is still missing, so that nobody gets a
second account by accident. If only other details are missing, Hearth writes a warning to the server
log and goes on with the ID token alone.

**Signatures.** Hearth accepts ID tokens signed with `RS256`, `RS384`, `RS512`, `PS256`, `PS384`,
`PS512`, `ES256`, `ES384`, `ES512` or `EdDSA` (Ed25519). It refuses `none` and the shared-secret
algorithms (`HS256` and similar). The key in `jwks_uri` has to fit the algorithm.

### A provider inside your own network

Hearth calls the provider's `token_endpoint`, `jwks_uri` and `userinfo_endpoint` itself. By default
it calls public addresses only, and trusts public certificate authorities only. For a provider with
a private address or a certificate of your company's own authority, name both:

```yaml
security:
  login_providers:
    allowed_networks: ["10.20.0.0/16"]
    ca_file: /etc/hearth/company-ca.pem
```

`hearth config validate` warns about a provider address that Hearth would not call. See
[`security.login_providers`](./configuration-reference.md#securitylogin_providers) for the limits. The `authorization_endpoint`, and a SAML provider, need no entry: only
the user's browser goes there.

### When an OIDC sign-in fails

The user sees a general message. The server log has a line with the details, and the audit log has a
`login_failed` event with the method `federation` and a `reason`:

| `reason` | Meaning |
|---|---|
| `denied` | The user cancelled at the provider. |
| `provider_refused` | The provider sent the user back with another error. The log line has its text. Look at the application's settings at the provider. |
| `provider_error` | A call to the provider failed. The log line has the status and the provider's error, such as `invalid_client` for a wrong or expired client secret. |
| `issuer` | The ID token's `iss` is not the configured `issuer`. The log line shows both: often it is only a `/` at the end. |
| `audience`, `authorized_party` | The ID token is for another client. Compare `client_id`. |
| `key` | `jwks_uri` does not list the key that signed the ID token. |
| `algorithm`, `signature` | The signature uses an algorithm that Hearth refuses, or does not fit the key. |
| `expired` | The ID token is too old or not valid yet. Compare the clocks of both servers, or raise `leeway_seconds` (300 at most). |
| `nonce` | The ID token belongs to another sign-in. |
| `parse` | Hearth cannot read the ID token, or a claim such as `sub` is missing. |
| `user_id` | `claim_mappings` maps `sub` to a claim that the provider did not send. The log line names it. Let the provider send it for every user, or correct the mapping. |
| `browser` | The sign-in did not begin in this browser. |
| `not_fresh` | The app asked for a new sign-in, and the provider did not confirm one. |
| `rejected` | The sign-in was already used, took longer than its time limit, or was refused for another cause that the log line names. |

---

## Setting up SAML federation (Hearth as SP)

**Use case:** enterprise customers or internal tooling where the IdP only supports SAML 2.0
(Okta SAML, Azure AD SAML, ADFS, Shibboleth, OneLogin, etc.).

In this setup Hearth acts as the **Service Provider (SP)** and the upstream directory is the
**Identity Provider (IdP)**.

> **Keycloak operators:** Keycloak's **Identity Providers → SAML v2.0** configuration maps
> directly to the `type: saml` provider block in Hearth. See the
> [Keycloak mapping table](#keycloak--hearth-federation-mapping) below.

### Step 1 — Retrieve Hearth's SP metadata

Before registering with the IdP, get Hearth's SP metadata. Hearth generates it dynamically:

```bash
curl -s "https://auth.example.com/ui/realms/<realm>/federation/saml/metadata?idp=<provider-name>"
```

The metadata XML contains Hearth's SP **entity ID** and **Assertion Consumer Service (ACS)**
URL. You will need both when registering Hearth at the IdP.

The ACS URL has the form:
```
https://auth.example.com/ui/realms/<realm>/federation/saml/acs
```

### Step 2 — Register Hearth as an SP at the IdP

In your IdP's admin console, create a new SAML application/trust and supply:
- **SP entity ID** — from the metadata (`entityID` attribute of `<EntityDescriptor>`)
- **ACS URL** — `https://auth.example.com/ui/realms/<realm>/federation/saml/acs`
- **Name ID format** — `emailAddress` (recommended) or `persistent`
- **Attribute mapping** — map email to `NameID` or a standard attribute URI

Download the IdP's **metadata XML** or copy its **entity ID**, **SSO URL**, and
**signing certificate**.

### Step 3 — Add to hearth.yaml

```yaml
oidc:
  issuer: "https://auth.example.com"

realms:
  default:
    federation:
      link_existing_accounts: confirm
      providers:
        corp-saml:
          type: saml
          display_name: "Corporate SSO"
          allow_new_users: true    # staff get an account at their first sign-in
          entity_id: "https://idp.corp.example/saml2"      # IdP entity ID
          sso_url:   "https://idp.corp.example/saml2/sso"  # IdP SSO URL (HTTP-Redirect)
          # Paste the IdP signing certificate PEM inline.
          idp_certificate_pem: |
            -----BEGIN CERTIFICATE-----
            MIICmzCCAYMCBgF...
            -----END CERTIFICATE-----
          sign_authn_requests: true    # give the IdP Hearth's certificate from the SP metadata
          want_assertions_signed: true # reject unsigned assertions
          # Map SAML attributes to Hearth user fields.
          attribute_map:
            email:        "urn:oid:0.9.2342.19200300.100.1.3"   # mail OID
            display_name: "urn:oid:2.16.840.1.113730.3.1.241"   # displayName OID
```

SAML login is initiated at:
```
https://auth.example.com/ui/realms/<realm>/federation/saml/begin?idp=corp-saml
```

The sign-in finishes only in the browser that opened this address. Hearth checks that with a
`Secure` cookie, so SAML sign-in needs HTTPS (or `localhost` in development).

> **`attribute_map` vs `claim_mappings`:** for `type: saml` use `attribute_map` (maps Hearth
> field names to SAML attribute URIs). The `claim_mappings` field is only used for OIDC
> providers. `hearth config validate` warns about a map, or a field name, that has no effect.

### SAML field reference

| Field | Required | Description |
|---|---|---|
| `entity_id` | Yes | IdP SAML entity ID (`entityID` in IdP metadata) |
| `sso_url` | Yes | IdP Single Sign-On Service URL (HTTP-Redirect binding) |
| `slo_url` | No | Not used. Signing out of Hearth does not sign the user out of the IdP; `hearth config validate` says so |
| `idp_certificate_pem` | Yes | IdP signing certificate, PEM-encoded (inline). During an IdP key rollover, paste the outgoing and the incoming certificate one after the other: an assertion signed by either is accepted. Remove the old one once the IdP has switched. Every certificate is parsed when the configuration is loaded or reloaded: an unusable one refuses startup (and `hearth config validate` names the realm and connector) instead of failing the first login. |
| `sign_authn_requests` | No | Sign outbound AuthnRequests with RSA-SHA256 (default: false). The certificate is in Hearth's SP metadata, which then says `AuthnRequestsSigned="true"`. Import it at the IdP before you require signed requests there. The certificate is valid for ten years and stays the same across restarts and upgrades. To replace it, see [Replace the signing key](#replace-the-signing-key). |
| `portal_sign_in` | No | Let users start from the IdP's portal, such as an Okta or Google Workspace tile (default: false). See [Sign-in from the company portal](#sign-in-from-the-company-portal). |
| `want_assertions_signed` | No | Reject assertions not individually signed (default: false; **strongly recommended `true` in production**) |
| `attribute_map` | No | Maps Hearth field names (`email`, `display_name`, `first_name`, `last_name`, `external_sub`) to SAML attribute names. Without `display_name`, Hearth uses the first and the last name; the value `NameID` takes the assertion's subject `NameID` instead of an attribute. If the IdP sends a transient `NameID`, which changes at each sign-in, map `external_sub` to an attribute that stays the same: Hearth refuses the sign-in otherwise |

### Replace the signing key

One RSA key of the realm signs the requests to every SAML provider that has
`sign_authn_requests: true`. A provider checks them with the certificate you gave it, so the new
certificate must be there before Hearth signs with the new key. Do it in this order:

1. Make the new key. Hearth goes on signing with the old one, and the SP metadata has both
   certificates:

   ```bash
   curl -X POST -H "Authorization: Bearer $TOKEN" \
     -H "X-Realm-ID: 00000000-0000-0000-0000-000000000000" \
     "https://auth.example.com/admin/realms/$REALM_ID/replace-saml-key?step=publish"
   ```

2. At every provider, import the SP metadata again, or add the second certificate. Keep the first.
   How long both certificates stay in the metadata is up to you: wait until every provider has the
   new one.
3. Call the same address with `?step=switch`. Hearth signs with the new key, and the old one and its
   certificate are gone from the metadata. In the data files the old key can stay, encrypted, until
   the next compaction.
4. At every provider, remove the old certificate.

**If the key was stolen,** use `?step=now`. It makes a new key, signs with it and removes the old
one in one step, also when a new key was waiting. Then replace the certificate at every provider at
once: until you do, the provider refuses Hearth's signed requests, and it still trusts the stolen
key.

The caller is an administrator of the system realm with `hearth.realm.admin`, as for suspending a
realm: a realm's own administrator gets `403`. The answer has the SHA-256 fingerprint of the new
certificate, so that you can compare it at the provider, and the audit log has a `realm_updated`
event with `replace_saml_key` for every step. A step that does not fit, such as `switch` without a
waiting key, is refused with `409` and changes nothing. In a cluster, every node uses the same key.
Upgrade every node before you use this: an older one keeps the old key until it restarts.

> **`want_assertions_signed` is enforced.** When set to `true`, the ACS rejects any inbound
> assertion that is not individually signed. A Response-level signature alone is not
> sufficient when `want_assertions_signed: true` — the assertion element itself must carry
> a valid signature from the configured IdP certificate.
>
> The SP metadata always says `WantAssertionsSigned="true"`, so that an IdP that reads it signs
> each assertion. With `want_assertions_signed: false`, Hearth also accepts an assertion without a
> signature of its own if the whole Response is signed. An answer without any signature is always
> refused.

### Sign-in from the company portal

With `portal_sign_in: true`, a tile in the IdP's portal opens Hearth. Register the ACS URL at the
IdP as usual; the tile needs no other address.

Hearth never accepts the message that the portal posts. It reads the issuer to pick the
connector, throws the message away, and starts a normal sign-in at that IdP. The user is already
signed in there, so this usually ends without a question, on the account page.

- The `RelayState` of the tile is ignored.
- Exactly one connector of the realm with `portal_sign_in: true` may have that `entity_id`.
- If the IdP answers with another portal message in place of an answer to Hearth's request,
  Hearth refuses it, so that the browser does not go round in circles. The user returns to the
  login page and can try again after one minute.

### How long a SAML session lasts

If the provider's answer says when its session ends (`SessionNotOnOrAfter`), the Hearth session ends
at that time too, or earlier if the realm's own limits say so. Using the session does not move that
time. An answer whose session is already over is refused. OpenID Connect has no such value, so only
the realm's limits apply there.

This ends the user's session at Hearth. An app that holds a refresh token goes on working until that
token's own end. To stop the app at once, unlink the account from the provider or sign the user out
everywhere.

### When a SAML sign-in fails

The user returns to the realm's login page, which says that the sign-in did not finish. It does not
say why: the audit log has a `saml_login_failed` event with a `reason`, and the server log has a line
with the details:

| `reason` | Meaning |
|---|---|
| `status` | The IdP answered that it does not sign the user in. Look at the application's settings and the log at the IdP. |
| `parse` | Hearth cannot read the answer. The log line says why: for example, the assertion is encrypted. Turn encryption off at the IdP; TLS protects the answer. |
| `user_id` | `attribute_map` maps `external_sub` to an attribute that the assertion lacks. The log line names it. Let the IdP send it for every user, or correct the mapping. |
| `signature` | The signature is missing or does not fit `idp_certificate_pem`. |
| `algorithm` | The signature uses an algorithm that Hearth refuses, such as SHA-1. |
| `issuer`, `audience`, `destination` | `entity_id`, the audience or the ACS URL differs between Hearth and the IdP. |
| `expired` | The answer is too old, or the clocks differ by more than a minute. |
| `not_fresh` | The app asked for a new sign-in, and the assertion's `AuthnInstant` is too old or missing. The IdP ignores `ForceAuthn`. |

[Auditing](auditing.md) lists the other reasons.

### When the provider's certificate expires

Hearth trusts the exact key that you configured, not the dates in the certificate, so sign-in goes on
after the certificate expires. From 30 days before, Hearth logs a warning at startup, when it reads
the configuration again, and at each sign-in through that provider. The warning names the
provider and the date. Ask the provider for the new certificate and add it to
`idp_certificate_pem`.

### SAML built-in security behaviors

Regardless of configuration, Hearth enforces the following SAML protections:

- **No compressed messages come in:** Hearth reads a `SAMLResponse` from a form post only and never
  decompresses it, so a small message cannot unpack into a large one.
- **`Conditions/NotOnOrAfter` required:** assertions without an expiry upper bound are
  rejected unconditionally — an unbounded assertion is replayable indefinitely.
- **One source per user field:** an attribute may occur more than once in an assertion, as
  Keycloak's role list does, but not one that `attribute_map` maps to a user field.
- **Audience and destination validated against a configured address:** Hearth compares them with
  `onboarding.base_url` or, without it, `oidc.issuer`, never with the `Host` header of the request.

See [Security Hardening Guide — SAML 2.0](./security-hardening.md#saml-20) for an
operator-focused summary of all SAML enforcement behaviors.

---

## Who may join through a provider

A person's first sign-in through a provider creates their Hearth account only if the realm lets
them join. By default it does not: registration is closed, so the sign-in is refused with a page
that says to ask an administrator. Choose one:

- **The provider knows your users** (your company's Okta, Entra ID or Keycloak): set
  `allow_new_users: true` on that provider. Everybody it signs in gets an account, whatever
  `auth.registration` says.
- **Anybody can have an account at the provider** (Google, GitHub, Apple): leave
  `allow_new_users` out, and let [`auth.registration`](configuration-reference.md#realmsnameauthregistration)
  decide. With `open`, everybody may join. With `domain_restricted`, only addresses in
  `allowed_domains` may; a sign-in that brings no usable address is refused. With `invite_only`
  or `disabled`, nobody joins this way.

```yaml
realms:
  default:
    federation:
      providers:
        okta:
          type: oidc
          allow_new_users: true    # staff get an account at their first sign-in
          issuer:                 "https://your-domain.okta.com"
          authorization_endpoint: "https://your-domain.okta.com/oauth2/v1/authorize"
          token_endpoint:         "https://your-domain.okta.com/oauth2/v1/token"
          jwks_uri:               "https://your-domain.okta.com/oauth2/v1/keys"
          client_id:     "${OKTA_CLIENT_ID}"
          client_secret: "${OKTA_CLIENT_SECRET}"
        google:
          type: google             # existing users only, while registration is closed
          client_id:     "${GOOGLE_CLIENT_ID}"
          client_secret: "${GOOGLE_CLIENT_SECRET}"
```

A user whose account is already linked to the provider signs in either way.

When Hearth starts or reloads, it logs a warning that names the providers which sign in existing
users only, because registration is closed and `allow_new_users` is not set.

The page of a refused sign-in does not say whether an account exists. The reason, and the setting
that would change it, are in the server's log (`federation: first sign-in refused`). A frequent
one: the person has an account, but the provider did not say that the address is verified, so
Hearth cannot offer to connect the two.

### Users without an email address

A provider may send no address for a user. Or `link_existing_accounts` is `disabled`, and the address
already belongs to another account. Hearth then makes the account with an address of its own,
`<uuid>@fed.<connector-id>.local`. Nobody receives mail there.

**For app developers:** the ID token and `/userinfo` of such a user hold no `email`, no
`email_verified` and no claim that you map to the address. Do not need `email`: identify a user by
`sub`. The user can add a real address on the account page, and later tokens then hold it.

---

## When an app asks for a new sign-in

An app asks for one with `prompt=login` or `max_age` ([OpenID Connect
Core](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest)). Hearth asks for one
itself when the account page sends a user with an old session to sign in again, for example before a
change of a passkey. A user who picks a provider is then asked there too, and Hearth checks the
answer. When Hearth itself asks, it accepts an answer that does not say the time.

| Provider | What Hearth sends | What Hearth checks |
|---|---|---|
| OIDC | `max_age`, and `prompt=login` when only a new sign-in will do | `auth_time` in the ID token |
| Google | `prompt=select_account` and a request for `auth_time`; Google has no `prompt=login` | `auth_time` in the ID token |
| Apple | nothing; Apple has no such parameter | `auth_time` in the ID token |
| SAML | `ForceAuthn="true"` | `AuthnInstant` in the assertion |
| GitHub | nothing | GitHub never says when the user signed in, so Hearth refuses GitHub when an app asks for a new sign-in |

If the time is older than the app allows, or the provider sends none, the user returns to the login
page, which says so, and can sign in another way. The provider's clock may differ by
`leeway_seconds` (60 by default).

`auth_time` in Hearth's ID token is the time of the sign-in at the provider. If the provider does not
say it, the ID token has no `auth_time`.

---

## Account-linking policy

`link_existing_accounts` controls what happens when a federated identity asserts an email
address that matches an existing local Hearth user.

```yaml
realms:
  default:
    federation:
      link_existing_accounts: confirm   # default
```

| Value | Behavior | When to use |
|---|---|---|
| `disabled` | Never link — a new account, even if a verified email matches | Strict isolation; users get separate accounts per IdP |
| `confirm` | Ask the user to prove that the local account is theirs, with the strongest proof it has: an authenticator code or a passkey, otherwise the password. An account without a password or passkey, for example that of an invited person, also gets a link by email **(default; Keycloak-equivalent safety posture)** | Any public-facing realm |
| `auto` | Silently link on verified email match — no re-auth step, except for the account of an administrator of the realm or of an organization, which always asks as `confirm` does | Single high-trust IdP where the IdP verifies email (such as Google) — **account-takeover risk otherwise** |

**An account with an authenticator app or a passkey is linked after a sign-in.** Its password alone
does not link it. The page sends the user to sign in, and the link can be made in the five minutes
after a sign-in that proved the second factor. After any other sign-in the page asks for a code or a
passkey. This is the rule for every change of sign-in methods.

**An account without a password or passkey confirms by email.** Hearth sends a link to the
account's own address. It works once, for 10 minutes, and only in the browser where the person
started to sign in: the link alone connects nothing, and neither does that browser without it.

Each server sends one address at most three mails an hour for sign-ins through a provider. The page
stays the same when no further mail is sent; the server log says so. For an account that is waiting
to be connected, a new sign-in in the same browser replaces the earlier one, so after the third mail
wait for the hour to pass.

**Whoever proves an address takes over a waiting account.** If somebody registered an address and
never verified it, and its owner then signs in through a provider that verified the address, Hearth
mails a link to the address, with `confirm` as with `auto`, and asks for no password. Links mailed to
that account before stop working. When the owner opens the new link, the account becomes theirs: the
password, passkeys, second factor, sessions and provider links set before are removed.

**An unverified address never opens or connects an account that exists.** When the provider does
not say that the address is verified, and an account already has that address, or had it until it
was deleted less than 90 days ago, Hearth creates nothing and shows the same "check your email"
page as for a new account. The mail to that address has no link: it says that the sign-in was not
accepted and what the person can do.

**A new account on an address the upstream did not verify waits for that address.** When a
federated login provisions a user just in time, the upstream's email is taken as verified only
if the upstream said so (`email_verified: true`; for SAML, only when the connector sets
`trust_asserted_email: true`). Otherwise the account is created `PendingVerification`, like a
self-registered one: Hearth mails the address a verification link and shows the "check your
email" page instead of signing the user in. The verification keeps the federated link only
when it is completed in the browser that performed the federated login (a cookie that login
set, bound to the mailed token); the same federated login then signs in normally. Completed in
any other browser, the account is activated **without** the federated link, and the removal is
audited as `federation_account_unlinked` (`reason:
email_verified_outside_federated_login_browser`). This stops an upstream that lets users claim
any address from pre-creating — and keeping a way into — an account on someone else's address.

> ⚠️ **`auto` is an account-takeover risk.** It removes the phishing-protection gate: Hearth
> attaches the upstream identity to whatever local account already holds that email address,
> with no local re-authentication. The security of every local account in the realm therefore
> rests entirely on the upstream IdP verifying email addresses. If any connector can assert an
> address it has not verified — a
> generic `type: oidc` IdP can be configured to send `email_verified: true` for anything — an
> attacker registers upstream with a victim's address and signs straight into the victim's
> existing Hearth account, inheriting its roles, groups and permissions without ever knowing
> the victim's password. A compromised upstream account gives the same access. The setting is
> realm-wide, so a single low-trust connector weakens every account in the realm. Only use
> `auto` when: (1) the upstream IdP verifies email addresses, and (2) your realm federates to
> exactly one IdP. Google and GitHub verify email addresses.

> **Keycloak equivalent:** Keycloak's **First Broker Login** authentication flow with the
> "Detect Existing Account" and "Confirm Link Existing Account" steps maps to Hearth's
> `link_existing_accounts: confirm`.

A signed-in user lists and unlinks their external identities at
`/ui/account/linked-accounts`. Unlinking an identity signs the user out on all devices, the browser
in hand included, as deleting a passkey does.

**The user gets a mail when an identity is linked, and when the user unlinks one.** It goes to the
address of the Hearth account and names no provider. Every link to an existing account sends it, with `auto` as with
`confirm`, for SAML as for the other providers. An account that the sign-in creates gets no such mail,
and neither does one that still waits for its first verification mail. When the mail cannot be sent,
the change stays and the audit log holds `sign_in_notice_failed`.

**A disabled account stays closed.** If the address that the provider sends belongs to a disabled
account, the sign-in is refused in every mode, also with `disabled`: Hearth makes no second account
for it. A disabled account and a suspended realm end on the sign-in page with a message.

**One account holds one identity of each provider.** A second one, for example because the address
moved to another person at the provider, is refused until the first is unlinked.

**Links belong to the issuer.** If you change the `issuer` (for SAML, the `entity_id`) or the `type`
of a provider and keep its key, Hearth removes the links to its accounts when it reads the
configuration, and logs a warning. Someone else may have the same user ID at the new issuer. The
links do not come back if you change the value back, so check it before you restart. Afterwards:

- With `confirm`, a user whose verified address is the one of the account links again after a
  sign-in to it with a password, a passkey or a magic link.
- A user who had no other way to sign in needs an administrator, who can send a password e-mail.
- An account that was made without a usable address is not found again. The user starts with a new
  account.

**Passkeys stay when a provider goes.** Removing a provider ends the sessions that began through it.
Passkeys that users created during such a session keep working. If the provider was broken into,
check the accounts that used it, and revoke each passkey that its user does not recognize on the
user's page in the admin console.

**Audit log.** The events for a sign-in through a provider, a new account and a new link name the
Hearth user as the actor. The new-account and link events, and the completed SAML sign-in, hold the
user ID at the provider in the details, as `external_sub`.

**Sessions end with the provider.** When a provider leaves the configuration or its issuer changes,
the sessions that began through that provider end at once. Sessions that began another way stay.

---

## Custom claim mappings

By default Hearth reads the standard OIDC claims (`email`, `name`, `sub`) from the upstream
token. Some IdPs use non-standard claim names. Use `claim_mappings` to remap them.

```yaml
realms:
  default:
    federation:
      providers:
        okta:
          type: oidc
          issuer:                 "https://your-domain.okta.com"
          authorization_endpoint: "https://your-domain.okta.com/oauth2/v1/authorize"
          token_endpoint:         "https://your-domain.okta.com/oauth2/v1/token"
          jwks_uri:               "https://your-domain.okta.com/oauth2/v1/keys"
          client_id:     "${OKTA_CLIENT_ID}"
          client_secret: "${OKTA_CLIENT_SECRET}"
          claim_mappings:
            email: "email_address"  # map Hearth's "email" to the "email_address" claim
            name:  "display_name"   # optional: map Hearth's "name" to "display_name"
```

The key is the **Hearth field name**: `email`, `email_verified`, `name`, `given_name`,
`family_name`, `picture` or `sub`. The value is the **upstream claim name** as it appears in the ID
token or userinfo response. `hearth config validate` warns about another key, which has no effect.
Every mapping reads the claims as the provider sent them, never the result of another mapping.

**A mapped address counts as unverified.** `email_verified` in the token speaks about the token's
own `email`. When `claim_mappings` takes the address from another claim and the two differ, Hearth
does not use it: the address is not linked to an existing account, and a new account has to verify
it. If your provider guarantees the other claim too, say so by mapping `email_verified` as well, to
the claim that proves it.

**Map `sub` only to a claim that every user has.** Hearth refuses the sign-in of a user whose ID
token and userinfo answer both lack the mapped claim. It does not use the plain `sub` instead,
because that could be the mapped value of another user. The user sees that the provider did not send
the user ID; the server log names the missing claim. The same holds for `external_sub` of a SAML
provider.

Common remappings:

| Provider | Hearth field | Upstream claim |
|---|---|---|
| Azure AD | `email` | `upn` |
| Azure AD (some tenants) | `email` | `preferred_username` |
| Okta (custom app) | `email` | `email_address` |
| PingFederate | `name` | `cn` |

> `claim_mappings` applies only to `type: oidc` and `google` providers. For `type: saml`, use
> `attribute_map` instead (see the SAML section above).

---

## Keycloak → Hearth federation mapping

| Keycloak concept | Hearth equivalent | Notes |
|---|---|---|
| **Identity Providers** (Admin Console → Identity Providers → Add) | `realms.<name>.federation.providers` in `hearth.yaml` | Hearth's providers are YAML-only; UI is read-only |
| **Identity Provider type: Google** | `type: google` | Same OAuth 2.0 / OIDC flow |
| **Identity Provider type: GitHub** | `type: github` | Same OAuth 2.0 flow (no OIDC) |
| **Identity Provider type: Microsoft** | `type: oidc` with your tenant's endpoints | Not tested yet, see [Microsoft Entra ID](#microsoft-entra-id-azure-ad) |
| **Identity Provider type: OIDC v1.0** | `type: oidc` | Supply `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri` |
| **Identity Provider type: SAML v2.0** | `type: saml` | Supply `entity_id`, `sso_url`, `idp_certificate_pem` |
| **Display Name** | `display_name` | Optional; defaults to the provider key |
| **Client ID / Client Secret** | `client_id` / `client_secret` | Same semantics |
| **Default Scopes** | `scopes` | Defaults to `openid email profile` for OIDC |
| **Issuer / validateSignature** | `issuer` / `jwks_uri` | Hearth always validates signatures |
| **First Broker Login → "Detect Existing Account"** | `link_existing_accounts: confirm` | Keycloak's default; Hearth's default |
| **First Broker Login → no detection** | `link_existing_accounts: disabled` | JIT-provision only |
| **Trust Email** (First Broker Login) | `link_existing_accounts: auto` | Auto-link on verified email match — **account-takeover risk**, see [Account-linking policy](#account-linking-policy) |
| **Identity Provider Mapper: Hardcoded Role** | Not supported | A new user has no roles. Assign them in the console or with `POST /admin/users/{id}/roles`, or put the user into a group |
| **Identity Provider Mapper: Attribute Importer** | `claim_mappings` (OIDC) or `attribute_map` (SAML) | |
| **SAML → Mapper: User Attribute** | `attribute_map: { <hearth-field>: "<saml-uri>" }` | |
| **SAML → NameID format** | Configured at the IdP; Hearth reads `NameID` automatically | |
| **SAML → Want AuthnRequests Signed** | `sign_authn_requests: true` | |
| **SAML → Validate Signatures** | `want_assertions_signed: true` | Recommended for production |
| **LDAP User Federation** | Not supported (removed in 3.0.0) | Provision directory users over SCIM, import them, or federate to an OIDC/SAML IdP in front of the directory |

---

## Auth0 Connection → Hearth federation mapping

| Auth0 concept | Hearth equivalent | Notes |
|---|---|---|
| **Connections → Social → Google** | `type: google` | |
| **Connections → Social → GitHub** | `type: github` | |
| **Connections → Enterprise → Microsoft Entra ID** | `type: oidc` with your tenant's endpoints | Not tested yet, see [Microsoft Entra ID](#microsoft-entra-id-azure-ad) |
| **Connections → Enterprise → OIDC** | `type: oidc` with explicit endpoints | |
| **Connections → Enterprise → SAML** | `type: saml` | |
| **Connection Name** | Provider key (the map key under `providers:`) | Becomes the `?idp=` URL parameter |
| **Display Name** | `display_name` | |
| **Client ID / Client Secret** | `client_id` / `client_secret` | |
| **Scope** | `scopes` list | |
| **Attribute Mapping** | `claim_mappings` (OIDC) or `attribute_map` (SAML) | |
| **Default action: link accounts** | `link_existing_accounts: auto` | Only for high-trust IdPs — **account-takeover risk**, see [Account-linking policy](#account-linking-policy) |
| **Default action: always create new user** | `link_existing_accounts: disabled` | |
| **Require identifier re-login before linking** | `link_existing_accounts: confirm` (default) | |
| **SAML → IdP URL** | `sso_url` | |
| **SAML → IdP Signing Certificate** | `idp_certificate_pem` | Paste PEM inline or use `${ENV_VAR}` |
| **SAML → User ID Attribute** | `attribute_map: { external_sub: "<uri>" }` | Without it, Hearth takes the `NameID` |
| **AD/LDAP connector** | Not supported (removed in 3.0.0) | Provision directory users over SCIM, import them, or federate to an OIDC/SAML IdP in front of the directory |
| **Connections → Passwordless** | Built-in to Hearth (magic link) | Allow it with `magic_link` in `realms.<name>.auth.allowed_auth_methods` |

---

## Full provider field reference

The following fields are available on every provider entry. Fields marked *preset-inferred*
are auto-populated for named presets (`google`, `apple`, `github`) and do not
need to be specified unless you want to override a default.

| Field | Type | Presets | Description |
|---|---|---|---|
| `type` | string | — | **Required.** One of: `google`, `apple`, `github`, `oidc`, `saml` |
| `display_name` | string | preset-inferred | Name on the login button, after "Sign in with". For `oidc` and `saml` it defaults to the provider key |
| `allow_new_users` | bool | — | Whether somebody without an account here gets one at their first sign-in, whatever `auth.registration` says (default: false). See [Who may join through a provider](#who-may-join-through-a-provider) |
| `client_id` | string | required | OAuth client ID registered at the upstream IdP |
| `client_secret` | string | required, except for `apple` | OAuth client secret (use env var: `"${MY_SECRET}"`) |
| `apple_team_id`, `apple_key_id`, `apple_private_key_pem` | string | — | **`type: apple` only, required.** See [Setting up Apple Sign In](#setting-up-apple-sign-in) |
| `issuer` | string | preset-inferred | OIDC issuer URL. Required for `type: oidc`. |
| `authorization_endpoint` | string | preset-inferred | Required for `type: oidc` |
| `token_endpoint` | string | preset-inferred | Required for `type: oidc` |
| `jwks_uri` | string | preset-inferred | Required for `type: oidc` |
| `userinfo_endpoint` | string | preset-inferred | Optional even for `type: oidc`. Asked for details that the ID token leaves out |
| `scopes` | list of strings | preset-inferred | Defaults to `[openid, email, profile]` for OIDC types |
| `claim_mappings` | map | — | `oidc` and `google` only. Renames upstream claims to Hearth field names |
| `leeway_seconds` | integer | — | Clock difference that Hearth allows when it checks an ID token (default: 60, at most 300). Not used for SAML |
| `entity_id` | string | — | **SAML only.** IdP entity ID |
| `sso_url` | string | — | **SAML only.** IdP SSO URL (HTTP-Redirect binding) |
| `slo_url` | string | — | **SAML only.** Not used: signing out of Hearth does not sign the user out of the IdP |
| `idp_certificate_pem` | string | — | **SAML only.** IdP signing certificate, PEM inline; several concatenated certificates during a key rollover. Parsed at load and reload — an unusable certificate refuses startup |
| `sign_authn_requests` | bool | — | **SAML only.** Sign outbound AuthnRequests (default: false) |
| `portal_sign_in` | bool | — | **SAML only.** Let users start from the IdP's portal (default: false) |
| `want_assertions_signed` | bool | — | **SAML only.** Reject unsigned assertions (default: false) |
| `trust_asserted_email` | bool | — | **SAML only.** Treat the asserted address as verified (default: false) |
| `attribute_map` | map | — | **SAML only.** Maps Hearth field names to SAML attribute URIs |
