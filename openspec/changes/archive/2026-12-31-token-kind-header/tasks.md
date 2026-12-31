## 1. Server

- [x] 1.1 Issue access tokens with `typ` `at+jwt` and refresh tokens with `rt+jwt`.
- [x] 1.2 Refuse a header `typ` that is not the one for `token_type`.
- [x] 1.4 Accept only an ID token as `id_token_hint`.
- [x] 1.3 Put `client_id` on `client_credentials` and JWT-bearer access tokens.

## 2. SDKs

- [x] 2.1 Refuse a token whose header `typ` is not `at+jwt` where an access token is expected. Done by the change `sdk-token-kind` in the TypeScript, Python and Go SDKs.
