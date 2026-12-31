# Hearth Python SDK

Python client for the [Hearth](https://github.com/hearth-auth/hearth) identity API.

> **SDK Specification:** This SDK must conform to the [Hearth SDK Common Specification](https://github.com/hearth-auth/hearth/blob/main/openspec/specs/sdk-support-contract/spec.md).

## Installation

```bash
pip install hearth-sdk
```

Needs Python 3.11 or later. SDK 6.x is for Hearth server 6.x: the SDK and the server have the same major version.

## Quick start

```python
from hearth import HearthClient

client = HearthClient(
    base_url="https://hearth.example.com/realms/acme",  # the realm issuer
    realm_id="acme",
    audience="https://api.example.com",  # optional; default "hearth"
)

claims = client.verify_token(token)          # raises on a token that does not verify
client.has_permission(token, "docs.write")   # verifies, then checks; False if it does not verify
```

The realm is given by its name — in the address as `/realms/<name>`, or in `realm_id`. Every call goes under that issuer and sends no `X-Realm-ID` header. A realm UUID is refused with `ConfigurationError`; the main client speaks realm names, not UUIDs.

`has_permission`, `has_role`, `in_group` and `in_org` are instance methods.
Each calls `verify_token` first and returns `False` for a token that does not
verify.

### Sign in

```python
# Login route: keep state and code_verifier in the user's session.
login = client.begin_login("https://myapp.example.com/callback", "openid profile email")
session["oauth_state"] = login.state
session["code_verifier"] = login.code_verifier
# ... redirect the browser to login.authorization_url

# Callback route: `query` holds the query parameters of the request.
state = session.pop("oauth_state", None)
if not state or query.get("state") != state:
    ...  # refuse the request with 400
elif query.get("error"):
    ...  # no sign-in: "access_denied" when the user pressed Deny
else:
    tokens = client.complete_login(
        query["code"], session.pop("code_verifier"), "https://myapp.example.com/callback"
    )
```

The client needs its `client_id`, and its `client_secret` when it has one. The
[Python guide](https://github.com/hearth-auth/hearth/blob/main/docs/guides/sdks/python.mdx)
shows the routes for Flask, FastAPI and Django.

`begin_login` takes three more options, by name:

| Option | Meaning |
|--------|---------|
| `organization` | ID or slug of the organization to sign in to. |
| `prompt` | `"login"` makes the user sign in again. `"none"` shows no page. |
| `resource` | Resource URI of the API that the access token is for. |

To sign a user in to an organization, name it:

```python
login = client.begin_login("https://myapp.example.com/callback", organization="acme")
```

The tokens then carry the organization's ID as `oid`, so that `in_org` and
`claims.organization_id()` work. Without the option they carry no `oid`. When the user is not
a member, the callback gets `error=access_denied`.

### ID tokens

The SDK does not verify ID tokens. `verify_token` accepts only access tokens: the header `typ` must be
`at+jwt` (RFC 9068), so it refuses an ID token and a refresh token.
To read who signed in, call the userinfo endpoint with the access token. If you need the
claims of the ID token itself, verify it with an OpenID Connect library: signature, `iss`,
`aud` (your client ID), `exp` and `nonce`.

### Audience

`verify_token` always checks `aud` (RFC 9068 §4); the check cannot be turned
off. The expected audience is the `audience` keyword, default `"hearth"`
(`hearth.client.DEFAULT_AUDIENCE`): the audience Hearth mints when a client
names no resource. An API registered as a protected resource sets its resource
URI. `verify_token(token, audience=...)` overrides it for one call, as does the
FastAPI dependency's `audience=`. The client ID is not the audience: only ID
tokens are checked against a client ID (OIDC Core). An empty `audience` raises
`ConfigurationError`.

### DPoP-bound tokens

The SDK does not check DPoP proofs. It therefore refuses a DPoP-bound access token (one with a `cnf` claim) with `401`, in every mode, and `verify_token` raises `TokenInvalidError`. Hearth's own endpoints check the proof.

A direct `introspect()` call does not refuse it: Hearth answers `active: true`, and the answer does not say that the token is bound. Code that makes this call must refuse a token with a `cnf` claim itself.

## Permission delivery modes

Hearth supports three permission delivery modes controlled by the `access_token_authorization`
field on the OAuth client registration. The Python SDK exposes all three via explicit middleware
and client methods. **Mode is always configured explicitly — the SDK never auto-detects it from
JWT claim presence.** An unknown mode raises `ConfigurationError`.

The ASGI, WSGI, FastAPI and Django adapters share one check. In every mode it refuses a token
for another audience; in `introspection` and `decision` mode it leaves the signature to Hearth.
A handler reads the checked claims from `request.state.hearth_claims` (Starlette),
`environ["hearth.claims"]` (WSGI), `request.hearth_claims` (Django) or the injected
`VerifiedClaims` (FastAPI). With `organization_id` or `resource` set, a token from another
organization, or for another resource, gets `403`.

The Django middleware and `@require_permission` both read the `HEARTH_*` settings.

### embedded (default)

Permissions are embedded in the JWT at issuance. The middleware verifies the
token's Ed25519 signature against the realm's cached JWKS — plus `exp`, `nbf`,
`iss` and `aud` — before reading the `permissions` claim, so there is no per-request
network call once the JWKS is warm. A token that does not verify gets `401`. When the
keys cannot be fetched, the answer is `503`.

```python
from hearth.middleware import WsgiPermissionMiddleware

# Flask example
app.wsgi_app = WsgiPermissionMiddleware(
    app.wsgi_app,
    client=client,
    permission="docs.write",
    mode="embedded",
)
```

### decision

The server makes a live per-request decision via `POST /oauth/authorize`. Fail-closed on errors.

```python
# Starlette / FastAPI example
from hearth.middleware import RequirePermissionMiddleware

app = RequirePermissionMiddleware(
    app,
    client=client,
    permission="docs.write",
    mode="decision",
)
```

> **WebSocket connections are not checked.** `RequirePermissionMiddleware` checks HTTP requests
> only, in every mode. A browser cannot send an `Authorization` header with a WebSocket. Send the
> token in another way, for example in the first message, and call `client.verify_token` in the
> WebSocket handler before you use the connection.

Or call directly (returns `CheckPermissionResponse(allowed=False)` on any error):

```python
result = client.check_permission(access_token, "docs.write")
if not result.allowed:
    raise PermissionError("forbidden")
```

### introspection

The server introspects the token live via `POST /realms/{realm_id}/introspect` (RFC 7662).
The response echoes a `mode` field; middleware rejects tokens whose echoed mode does not
match the configured expectation.

```python
from hearth.middleware import RequirePermissionMiddleware

app = RequirePermissionMiddleware(
    app,
    client=client,
    permission="docs.write",
    mode="introspection",
    client_id="<resource-server-client-id>",
    client_secret="<secret>",   # required — introspection serves confidential clients only
)
```

Hearth refuses a public client at the introspection endpoint with `401 invalid_client`, so
`introspect()` raises `ConfigurationError` without sending a request when `client_secret` is
missing; the middleware maps that to a denial.

Or call directly:

```python
from hearth.errors import AuthorizationModeMismatchError

resp = client.introspect(access_token, client_id="<cid>", client_secret="<sec>")
if not resp.active:
    raise PermissionError("inactive token")
if resp.mode != "introspection":
    raise AuthorizationModeMismatchError("introspection", resp.mode or "")
if "docs.write" not in (resp.permissions or []):
    raise PermissionError("forbidden")
```

## Admin client

`AdminClient` calls the admin API (`/admin/*`) with an admin Bearer token, for one realm
named by its UUID (sent as `X-Realm-ID`). The UUID comes from `GET /admin/realms` or the
realm page of the console, not from the name the main client uses; a name raises
`ConfigurationError`. Its routes and request bodies come from a client generated from
`docs/api/openapi.json` (`hearth.generated.admin`, regenerated by `make sdk-admin-gen`); do
not import the generated package directly — its names follow the spec and may change.

```python
from hearth import AdminClient, CreateOrganizationRequest

with AdminClient("https://auth.example.com", admin_token, realm_uuid) as admin:
    org = admin.create_organization(
        CreateOrganizationRequest(slug="acme", display_name="Acme")
    )
    admin.add_member_role(org.id, user_id, "billing")
    page = admin.list_organizations()
```

| Area | Methods |
|------|---------|
| Users | `create_user`, `list_users`, `get_user`, `update_user`, `delete_user` |
| Realms (read + delete; realms live in `hearth.yaml`) | `list_realms`, `get_realm`, `delete_realm` |
| OAuth clients (`/admin/applications`) | `create_client`, `list_clients`, `get_client`, `update_client`, `regenerate_client_secret`, `delete_client` |
| Roles | `create_role`, `list_roles`, `get_role`, `update_role`, `delete_role` |
| Roles of a user | `list_user_roles`, `assign_user_role`, `unassign_role` |
| Groups | `create_group`, `list_groups`, `get_group`, `update_group`, `delete_group` |
| Organizations | `create_organization`, `list_organizations`, `get_organization`, `update_organization`, `delete_organization` |
| Organization members | `list_members`, `add_member`, `update_member`, `remove_member` |
| Organization invitations | `list_invitations`, `create_invitation`, `revoke_invitation` |
| Extra org member roles | `list_member_roles`, `add_member_role`, `remove_member_role` |

`assign_user_role` gives a role in one organization when `AssignUserRoleRequest` has an `org_id`. The role must be
made for that: `CreateRoleRequest(scope_kind="organization")` or `"any"`. The default is `realm`.

A non-success status raises `HearthError` (`status_code`, `message`).

## Errors

Every error of the SDK is a `HearthSdkError`. An error answer of the server raises its subclass
`HearthError`, with `status_code` and `message`. When Hearth issues no tokens because the user has pending
actions, the call raises `RequiredActionError`, with their names in `required_actions`. A failed connection raises an `httpx` error from
the calls that name no other error. A JWT-shaped part of an error message is replaced with
`[redacted]`, and `repr()` of an answer leaves its tokens and secrets out.

## Troubleshooting

**`DiscoveryError`** — verify `issuer_url` is reachable and returns a valid `/.well-known/openid-configuration`.

**`JWKSFetchError`** — check network connectivity to the JWKS endpoint. The SDK retries once on a cache miss before returning this error.

**`TokenExpiredError`** — the token's `exp` claim is in the past. Refresh the token or re-authenticate.

**`TokenInvalidError`** — JWT signature does not match any key in the JWKS. If the server recently rotated keys the SDK will re-fetch once automatically; persistent failures indicate a key mismatch.

**`TokenAudienceError`** — the token's `aud` claim does not contain the expected audience (`audience`, default `"hearth"`). Set `audience` to the resource URI the token was issued for; the client ID is not the audience.

See [openspec/specs/sdk-support-contract/spec.md](https://github.com/hearth-auth/hearth/blob/main/openspec/specs/sdk-support-contract/spec.md) Section 5 for the full error taxonomy.

---

## Agent Authentication (M5)

Enable `agent_auth.capabilities.identity = true` (plus `advanced = true` for AATs/transaction tokens) in `hearth.yaml`.

```python
import httpx, hashlib, json, base64, time, uuid
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

# ── DPoP proof (RFC 9449) ──────────────────────────────────────────────────
priv = ec.generate_private_key(ec.SECP256R1())
pub = priv.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
)
pub_numbers = priv.public_key().public_numbers()
x = base64.urlsafe_b64encode(pub_numbers.x.to_bytes(32, "big")).rstrip(b"=").decode()
y = base64.urlsafe_b64encode(pub_numbers.y.to_bytes(32, "big")).rstrip(b"=").decode()

canonical = json.dumps({"crv": "P-256", "kty": "EC", "x": x, "y": y}, separators=(",", ":"))
thumbprint = base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b"=").decode()

def b64u(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

def make_dpop_proof(htm: str, htu: str, nonce: str | None = None) -> str:
    header = {"alg": "ES256", "jwk": {"crv": "P-256", "kty": "EC", "x": x, "y": y}, "typ": "dpop+jwt"}
    claims = {"htm": htm, "htu": htu, "iat": int(time.time()), "jti": str(uuid.uuid4())}
    if nonce:
        claims["nonce"] = nonce
    signing_input = f"{b64u(header)}.{b64u(claims)}"
    der_sig = priv.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)  # convert DER → raw r||s for JWT
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{signing_input}.{base64.urlsafe_b64encode(raw_sig).rstrip(b'=').decode()}"

# ── client_credentials + DPoP ─────────────────────────────────────────────
token_url = f"{base_url}/realms/{realm_name}/token"
resp = httpx.post(token_url, data={"grant_type": "client_credentials"}, auth=(client_id, secret),
                  headers={"DPoP": make_dpop_proof("POST", token_url)})
nonce = resp.headers.get("dpop-nonce")
resp = httpx.post(token_url, data={"grant_type": "client_credentials"}, auth=(client_id, secret),
                  headers={"DPoP": make_dpop_proof("POST", token_url, nonce)})
access_token = resp.json()["access_token"]
# Decoded JWT claims will contain: cnf.jkt == thumbprint

# ── AAT (an agent's own token works too, then without agent_id) ────────────────────────────────
admin = {"Authorization": f"Bearer {admin_token}", "X-Realm-ID": realm_id}
root_aat = httpx.post(f"{base_url}/v1/aats", json={
    "agent_id": agent_id,
    "tools": [{"tool": "read_docs", "actions": ["read"]}],
    "scope": [],
    "expires_in_secs": 3600,
}, headers=admin).json()

# ── Transaction token ──────────────────────────────────────────────────────
txn = httpx.post(f"{base_url}/v1/transaction-tokens", json={
    "requesting_agent_id": agent_a_id,
    "target_agent_id": agent_b_id,
    "txn_id": f"txn-{uuid.uuid4()}",
}, headers=admin).json()
```

For the full surface (draft tracking, RFC 8693 exchange, Agent Card), see the [TypeScript SDK README](https://github.com/hearth-auth/hearth/blob/main/sdks/typescript/README.md#agent-authentication-m5).
