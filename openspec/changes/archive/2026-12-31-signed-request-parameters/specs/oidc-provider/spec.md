## MODIFIED Requirements

### Requirement: JWT authorization requests
Hearth SHALL accept a `request` parameter that holds a signed JWT on an authorization request (RFC 9101). A `request` JWT is optional. It MAY be sent directly to `/authorize` or pushed through PAR. When one is present, Hearth SHALL enforce:

- The `request` JWT MUST be signed with a key from the client's registered JWKS.
- `iss` in the JWT MUST be the `client_id` of the client. A `client_id` in the JWT, when present, MUST match the `client_id` query parameter.
- `aud` in the JWT MUST name the issuer of the realm, the JWT MUST NOT be expired, and its `jti` MUST be new.

The supported signing algorithms (`request_object_signing_alg_values_supported`) SHALL be `EdDSA` (Ed25519), `RS256`, `PS256` and `ES256`.

#### Scenario: A request object overrides a query parameter
- **WHEN** a request object carries a `scope` that differs from the `scope` query parameter
- **THEN** the request object's `scope` is used

#### Scenario: A request object for another client
- **WHEN** the request object's `client_id` differs from the `client_id` query parameter
- **THEN** the request is refused

#### Scenario: A request object with an invalid signature
- **WHEN** the request object is not signed by a key in the client's JWKS
- **THEN** the request is refused

### Requirement: Only the query and fragment response modes are supported
`/authorize` SHALL return its response in one of two modes: `query`, the default for `response_type=code`, or `fragment`. Any other `response_mode` in the query, including `query.jwt`, `fragment.jwt` and `jwt`, SHALL be refused with an error redirect in the default mode, carrying `error=invalid_request` and `error_description=unsupported_response_mode`. One in a request object or in a pushed request SHALL be refused at `/authorize` with `400` and no redirect. Beside a request object the `response_mode` query parameter SHALL be ignored (RFC 9101 §6.3). Every authorization redirect, success and error alike, SHALL carry the RFC 9207 `iss` parameter.

#### Scenario: A JARM response mode is requested
- **WHEN** an authorization request carries `response_mode=query.jwt`
- **THEN** the browser is redirected in `query` mode with `error=invalid_request` and `error_description=unsupported_response_mode`

#### Scenario: Fragment mode
- **WHEN** an authorization request carries `response_mode=fragment` and succeeds
- **THEN** the code, `state` and `iss` are returned in the URI fragment

#### Scenario: An error redirect carries the issuer
- **WHEN** an authorization request fails with an error redirect
- **THEN** the redirect carries the `iss` parameter

## ADDED Requirements

### Requirement: Only the signed parameters of a request object count
Beside a `request` JWT, Hearth SHALL ignore the same parameters in the query or the form, and SHALL treat one that the JWT leaves out as absent (RFC 9101 §6.3). One parameter is an exception: on a push, a `dpop_jkt` in the form or the key of a DPoP proof SHALL count when the JWT has no `dpop_jkt`, and SHALL be refused when it differs from the one in the JWT. For a JWT sent directly to `/authorize` it SHALL honour `max_age` in the JWT. It SHALL refuse a `code_challenge_method` other than `S256`. `request` together with `request_uri` SHALL be refused.

#### Scenario: A parameter is only outside the request object
- **WHEN** a request object has no `prompt` and the query carries `prompt=none`
- **THEN** Hearth handles the request as one without `prompt`

### Requirement: A push may carry its parameters in the request object alone
`POST /as/par` SHALL accept a body that holds only the client's authentication, `client_id` and `request` (RFC 9126 §3). A body that carries `request_uri` SHALL be refused with `400 invalid_request`.

#### Scenario: Only a request object
- **WHEN** a client pushes `request` without a `redirect_uri` form field
- **THEN** the push succeeds with the `redirect_uri` of the request object

### Requirement: The JSON authorization endpoint does not skip a page the user must see
`POST /authorize` with a JSON body cannot show a page. It SHALL refuse a pushed request whose `prompt` asks for one with `400` and `login_required`, `consent_required` or `account_selection_required`. It SHALL refuse a user who has a pending required action with `400 required_actions_pending`.

#### Scenario: A pushed prompt for a new sign-in
- **WHEN** a client pushes `prompt=login` and sends the `request_uri` in a JSON body
- **THEN** the answer is `400` with `error: "login_required"` and no code

#### Scenario: A pending password change
- **WHEN** a user who must change their password is named by the bearer token
- **THEN** the answer is `400` with `error: "required_actions_pending"` and no code

### Requirement: Every form of an authorization request can carry max_age
`max_age` SHALL count in the query, in a request object, in a pushed form and in a pushed request object. A pushed `max_age` that is not a non-negative integer SHALL be refused with `400 invalid_request`. The browser page SHALL ask for a new sign-in when the last one is older, and SHALL finish the same request afterwards, also when it came from a single-use `request_uri` or request object. `POST /authorize` with a JSON body SHALL answer `400 login_required` instead.

#### Scenario: A pushed max_age and an older sign-in
- **WHEN** a signed-in browser opens a pushed request with `max_age=0`
- **THEN** the user signs in again and the app gets a code

#### Scenario: The JSON endpoint and an older sign-in
- **WHEN** a client pushes `max_age=0` and sends the `request_uri` to the JSON endpoint
- **THEN** the answer is `400` with `error: "login_required"` and no code
