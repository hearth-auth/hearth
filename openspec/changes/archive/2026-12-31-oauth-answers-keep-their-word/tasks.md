## 1. Tokens

- [x] 1.1 The realm's access-token lifetime counts for machine tokens
- [x] 1.2 The magic-link grant authenticates its application, applies its scopes, its second-factor rule and its DPoP key
- [x] 1.3 `/userinfo` shows no permission that the token does not carry
- [x] 1.4 An unknown permission in `scope` is `invalid_scope`
- [x] 1.5 Token exchange needs `subject_token_type`
- [x] 1.6 A native app redeems the code that it got at a loopback port of its choice

## 2. Answers

- [x] 2.1 Registered origins read `/userinfo` and `/v1/me/permissions`
- [x] 2.2 `WWW-Authenticate` on a refused token, `error_code` on every refusal
- [x] 2.3 `unauthorized_client` for a grant that the client may not use
- [x] 2.4 Discovery and the protected-resource document describe the realm
- [x] 2.5 `act` in the introspection answer of a delegated token

## 3. Clients

- [x] 3.1 Registration keeps the logout addresses
- [x] 3.2 The admin API refuses `require_consent: false` for a third-party application
- [x] 3.3 The assertion grant refuses a public client that sends a secret
- [x] 3.4 The SDKs send the client secret with a magic link
- [x] 3.5 The Keycloak import ignores `consentRequired: false`, and a stored third-party application without a consent page asks too
