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
missing. The middleware raises it when you construct it, unless the `client` has the credentials.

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
| Users | `create_user`, `list_users`, `get_user`, `update_user`, `delete_user`, `send_password_email` |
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

## API reference

The public names of the package. Import them from `hearth`, except where a title names another
module. `AccessTokenAuthorizationMode` is `Literal["embedded", "introspection", "decision"]`.

<!-- api-reference:start -->
### HearthClient

```python
class HearthClient:
    def __init__(self, base_url: str, realm_id: str, access_token: str | None=None, client_id: str | None=None, client_secret: str | None=None, jwks_ttl: float | None=None, timeout: float | httpx.Timeout | None=30.0, audience: str=DEFAULT_AUDIENCE): ...
    # Bootstrap a dev server, returning admin credentials (dev mode only).
    @staticmethod
    def bootstrap(base_url: str) -> BootstrapResponse: ...
    # Begin an authorization-code login: generate PKCE, build the authorization URL.
    def begin_login(self, redirect_uri: str, scopes: str | None=None, *, organization: str | None=None, prompt: str | None=None, resource: str | None=None) -> LoginBeginResult: ...
    # Complete an authorization-code login: exchange the callback code for tokens.
    def complete_login(self, code: str, code_verifier: str, redirect_uri: str) -> TokenResponse: ...
    # Exchange an authorization code for tokens.
    def exchange_code(self, code: str, client_id: str, client_secret: str | None, redirect_uri: str, code_verifier: str | None=None) -> TokenResponse: ...
    # Refresh an access token.
    def refresh_tokens(self, refresh_token: str, client_id: str, client_secret: str | None=None) -> TokenResponse: ...
    # Register a new OAuth client via the admin ``POST /clients`` endpoint.
    def register_client(self, req: RegisterClientRequest, access_token: str | None=None) -> OAuthClient: ...
    # Retrieve OpenID Connect userinfo.
    def userinfo(self, access_token: str | None=None) -> UserInfoResponse: ...
    # Retrieve the current user's effective permissions.
    def permissions(self, access_token: str | None=None) -> MePermissionsResponse: ...
    # Fetch the realm's Ed25519 keys. Keys of another kind are left out.
    def jwks(self) -> JwksDocument: ...
    # Fetch the OIDC discovery document.
    def discovery(self) -> dict[str, Any]: ...
    # Verify *token*, then check whether it carries *permission*.
    def has_permission(self, token: str, permission: str) -> bool: ...
    # Verify *token*, then check whether it carries *role*.
    def has_role(self, token: str, role: str) -> bool: ...
    # Verify *token*, then check whether it names membership in *group_slug*.
    def in_group(self, token: str, group_slug: str) -> bool: ...
    # Verify *token*, then check whether it is scoped to *org_id*.
    def in_org(self, token: str, org_id: str) -> bool: ...
    # Call POST /oauth/authorize to check a permission (decision mode).
    def check_permission(self, access_token: str, permission: str, organization_id: str | None=None, resource: str | None=None) -> CheckPermissionResponse: ...
    # Call POST /realms/{realm_id}/introspect (RFC 7662) to inspect a token.
    def introspect(self, access_token: str, client_id: str, client_secret: str | None=None, token_type_hint: str | None=None) -> IntrospectResponse: ...
    # Start a WebAuthn registration ceremony for the user of the token.
    def webauthn_register_begin(self, rp_id: str='', discoverable: bool=True, *, password: str | None=None, totp_code: str | None=None, assertion: dict[str, Any] | None=None, access_token: str | None=None) -> dict: ...
    # Complete a WebAuthn registration ceremony.
    def webauthn_register_complete(self, client_data_json: str, attestation_object: str, origin: str, discoverable: bool=False, *, access_token: str | None=None) -> dict: ...
    # Start a WebAuthn authentication ceremony.
    def webauthn_auth_begin(self, rp_id: str='', user_id: str | None=None) -> dict: ...
    # Complete a WebAuthn authentication ceremony.
    def webauthn_auth_complete(self, credential_id: str, client_data_json: str, authenticator_data: str, signature: str, origin: str, user_handle: str | None=None) -> dict: ...
    # Verify a JWT locally using JWKS-based Ed25519 signature verification.
    def verify_token(self, token: str, audience: str | None=None, issuer_url: str | None=None) -> Claims: ...
    # Obtain a token using the Client Credentials grant (RFC 6749 §4.4).
    def client_credentials(self, scope: str | None=None) -> TokenResponse: ...
    # Initiate the Device Authorization Flow (RFC 8628).
    def start_device_flow(self, scope: str | None=None) -> DeviceAuthorizationResponse: ...
    # Poll the token endpoint for Device Flow completion (RFC 8628 §3.4).
    def poll_device_token(self, device_code: str, client_id: str | None=None) -> TokenResponse | None: ...
    # Request a magic-link email for passwordless sign-in (§4.5.3).
    def request_magic_link(self, email: str, return_to: str | None=None) -> None: ...
    # Exchange a magic-link token for tokens (§4.5.3 / §7.2 C-12).
    def exchange_magic_link(self, token: str) -> TokenResponse: ...
    # Close the underlying HTTP client.
    def close(self) -> None: ...
```

### AdminClient

```python
class AdminClient:
    def __init__(self, base_url: str, admin_token: str, realm_id: str, timeout: float=30.0): ...
    # Create a new user.
    def create_user(self, req: CreateUserRequest) -> User: ...
    # List users with cursor-based pagination.
    def list_users(self, cursor: str | None=None, limit: int=50) -> PageResponse[User]: ...
    # Get a user by ID.
    def get_user(self, user_id: str) -> User: ...
    # Update an existing user.
    def update_user(self, user_id: str, req: UpdateUserRequest) -> User: ...
    # Delete a user.
    def delete_user(self, user_id: str) -> None: ...
    # Email the user a single-use link to choose a password.
    def send_password_email(self, user_id: str) -> str: ...
    # List realms with cursor-based pagination.
    def list_realms(self, cursor: str | None=None, limit: int=50) -> PageResponse[Realm]: ...
    # Get a realm by ID.
    def get_realm(self, realm_id: str) -> Realm: ...
    # Delete a realm.
    def delete_realm(self, realm_id: str) -> None: ...
    # Create a new OAuth client.
    def create_client(self, req: CreateClientRequest) -> OAuthClient: ...
    # List OAuth clients with cursor-based pagination.
    def list_clients(self, cursor: str | None=None, limit: int=50) -> PageResponse[OAuthClient]: ...
    # Get an OAuth client by ID.
    def get_client(self, client_id: str) -> OAuthClient: ...
    # Update an existing OAuth client.
    def update_client(self, client_id: str, req: UpdateClientRequest) -> OAuthClient: ...
    # Replace a confidential client's secret.
    def regenerate_client_secret(self, client_id: str) -> OAuthClient: ...
    # Delete an OAuth client.
    def delete_client(self, client_id: str) -> None: ...
    # Create a new realm-level role.
    def create_role(self, req: CreateRoleRequest) -> Role: ...
    # List realm-level roles with cursor-based pagination.
    def list_roles(self, cursor: str | None=None, limit: int=50) -> PageResponse[Role]: ...
    # Get a role by ID.
    def get_role(self, role_id: str) -> Role: ...
    # Update an existing role.
    def update_role(self, role_id: str, req: UpdateRoleRequest) -> Role: ...
    # Delete a role.
    def delete_role(self, role_id: str) -> None: ...
    # List the roles assigned to the user directly, not through a group.
    def list_user_roles(self, user_id: str) -> list[RoleAssignment]: ...
    # Give a user a role.
    def assign_user_role(self, user_id: str, req: AssignUserRoleRequest) -> RoleAssignment: ...
    # Take a role away, by the ``id`` of its assignment.
    def unassign_role(self, assignment_id: str) -> None: ...
    # Create a new realm-level group.
    def create_group(self, req: CreateGroupRequest) -> Group: ...
    # List realm-level groups with cursor-based pagination.
    def list_groups(self, cursor: str | None=None, limit: int=50) -> PageResponse[Group]: ...
    # Get a group by ID.
    def get_group(self, group_id: str) -> Group: ...
    # Update an existing group.
    def update_group(self, group_id: str, req: UpdateGroupRequest) -> Group: ...
    # Delete a group.
    def delete_group(self, group_id: str) -> None: ...
    # Create an organization. Refused in the system realm.
    def create_organization(self, req: CreateOrganizationRequest) -> Organization: ...
    # List organizations; follow ``next_cursor`` until it is ``None``.
    def list_organizations(self, cursor: str | None=None, limit: int=50) -> PageResponse[Organization]: ...
    # Get an organization by ID.
    def get_organization(self, org_id: str) -> Organization: ...
    # Update an organization; fields left as ``None`` keep their value.
    def update_organization(self, org_id: str, req: UpdateOrganizationRequest) -> Organization: ...
    # Delete an organization.
    def delete_organization(self, org_id: str) -> None: ...
    # List an organization's members with cursor-based pagination.
    def list_members(self, org_id: str, cursor: str | None=None, limit: int | None=None) -> PageResponse[OrganizationMember]: ...
    # Make a user of the realm a member at once, without an email.
    def add_member(self, org_id: str, req: AddMemberRequest) -> OrganizationMember: ...
    # Change a member's organization role.
    def update_member(self, org_id: str, user_id: str, req: UpdateMemberRequest) -> OrganizationMember: ...
    # Remove a member, and the roles that the user held in the organization.
    def remove_member(self, org_id: str, user_id: str) -> None: ...
    # List an organization's invitations with cursor-based pagination.
    def list_invitations(self, org_id: str, cursor: str | None=None, limit: int | None=None) -> PageResponse[OrganizationInvitation]: ...
    # Invite a person by email.
    def create_invitation(self, org_id: str, req: CreateInvitationRequest) -> OrganizationInvitation: ...
    # Revoke an invitation.
    def revoke_invitation(self, org_id: str, invitation_id: str) -> None: ...
    # List a member's extra organization role names.
    def list_member_roles(self, org_id: str, user_id: str) -> list[str]: ...
    # Give an organization member an extra role.
    def add_member_role(self, org_id: str, user_id: str, role_name: str) -> None: ...
    # Remove an extra role from an organization member.
    def remove_member_role(self, org_id: str, user_id: str, role_name: str) -> None: ...
    # Close the underlying HTTP client.
    def close(self) -> None: ...
```

### Claims, keys and PKCE

```python
class Claims:
    def __init__(self, payload: dict[str, Any]) -> None: ...
    # Decode a JWT string without verifying its signature.
    @classmethod
    def decode(cls, token: str) -> Claims: ...
    # Assert the token is temporally valid.
    def assert_valid(self, clock_skew_seconds: int=0) -> None: ...
    # Return the ``sub`` (subject) claim.
    def subject(self) -> str: ...
    # Return the ``iss`` (issuer) claim.
    def issuer(self) -> str: ...
    # Return the ``aud`` (audiences) claim normalised to a list.
    def audiences(self) -> list[str]: ...
    # Return the ``exp`` claim as a Unix timestamp, or None if absent.
    def expiry(self) -> int | None: ...
    # Return the ``iat`` claim as a Unix timestamp, or None if absent.
    def issuedAt(self) -> int | None: ...
    # Return the ``jti`` (JWT ID) claim, or None if absent.
    def jwtID(self) -> str | None: ...
    # Return the individual scopes from the ``scope`` claim.
    def scopes(self) -> list[str]: ...
    # Return True iff the token contains the given scope.
    def hasScope(self, scope: str) -> bool: ...
    # Return the ``scope`` claim as a space-delimited string (spec §4).
    def scope(self) -> str: ...
    # Return True iff the token's ``groups`` claim contains the given group.
    def in_group(self, group_id: str) -> bool: ...
    # Return True iff the token's ``oid`` claim matches org_id (exact).
    def in_org(self, org_id: str) -> bool: ...
    # Return the ``token_type`` claim (``'access'``, ``'refresh'``, or ``'required_action'``).
    def token_type(self) -> str: ...
    # Return the ``oid`` (organization ID) claim, or None if absent.
    def organization_id(self) -> str | None: ...
    # Return the ``org_groups`` claim (Keycloak-style paths, e.g. ``/org-slug/group``).
    def org_groups(self) -> list[str]: ...
    # Return True iff the token's ``roles`` claim contains the given role.
    def hasRole(self, role: str) -> bool: ...
    # Return True iff the token's ``permissions`` claim contains the given permission.
    def hasPermission(self, permission: str) -> bool: ...
    # Return an arbitrary claim by key.
    def get(self, key: str) -> Any: ...
```

```python
class JwksCache:
    def __init__(self, jwks_url: str, ttl: float | None=None, timeout: float | httpx.Timeout | None=10.0) -> None: ...
    # Return the cached Ed25519 key for *kid*.
    def get_key(self, kid: str) -> jwt.PyJWK: ...
```

```python
class PkcePair:
    code_verifier: str = field(repr=False)
    code_challenge: str

# Generate a fresh PKCE verifier/challenge pair using the S256 method.
def generate_pkce_pair() -> PkcePair: ...
```

### ASGI and WSGI middleware (`hearth.middleware`)

```python
class RequirePermissionMiddleware:
    def __init__(self, app: ASGIApp, *, client: HearthClient, permission: str, mode: str, client_id: str='', client_secret: str='', organization_id: str | None=None, resource: str | None=None) -> None: ...

class WsgiPermissionMiddleware:
    def __init__(self, app: WSGIApp, *, client: HearthClient, permission: str, mode: str, client_id: str='', client_secret: str='', organization_id: str | None=None, resource: str | None=None) -> None: ...
```

### FastAPI (`hearth.fastapi`)

```python
class HearthFastAPIDep:
    def __init__(self, *, client: HearthClient, mode: str, permission: str | None=None, audience: str | None=None) -> None: ...

class VerifiedClaims(BaseModel):
    sub: str
    iss: str
    exp: int | None = None
    aud: list[str] | None = None
    permissions: list[str] = []
    roles: list[str] = []
    groups: list[str] = []
    organization_id: str | None = None
    jti: str | None = None
    # Build a ``VerifiedClaims`` from a ``Claims`` object.
    @classmethod
    def from_claims(cls, claims: Claims) -> VerifiedClaims: ...
    # Return ``True`` iff the token contains the given permission.
    def has_permission(self, permission: str) -> bool: ...
    # Return ``True`` iff the token contains the given role.
    def has_role(self, role: str) -> bool: ...
    # Return ``True`` iff the token's ``groups`` claim contains *group_id*.
    def in_group(self, group_id: str) -> bool: ...

# Return an ``Annotated[VerifiedClaims, Depends(...)]`` type alias.
def require_permission(permission: str, *, dep: HearthFastAPIDep) -> type: ...

class HearthSettings(BaseSettings):
    base_url: str = ''
    realm_id: str = ''
    client_id: str | None = None
    client_secret: str | None = Field(default=None, repr=False)
    # Construct a ``HearthClient`` from these settings.
    def to_client(self) -> HearthClient: ...
```

### Django (`hearth.django`)

```python
class HearthDjangoMiddleware:
    def __init__(self, get_response: Callable) -> None: ...

# View decorator that enforces a Hearth permission check on a specific view.
def require_permission(permission: str, *, client: HearthClient | None=None, mode: str | None=None, client_id: str | None=None, client_secret: str | None=None, organization_id: str | None=None, resource: str | None=None) -> Callable: ...
```

### Errors

```python
class HearthSdkError(Exception):
    def __init__(self, message: str='') -> None: ...

class HearthError(HearthSdkError):
    def __init__(self, status_code: int, message: str, details: dict | None=None): ...

class ConfigurationError(HearthSdkError):
    def __init__(self, message: str, field: str | None=None): ...

class DiscoveryError(HearthSdkError):
    def __init__(self, message: str, url: str | None=None, cause: Exception | None=None): ...

class JWKSFetchError(HearthSdkError):
    def __init__(self, message: str, url: str | None=None, cause: Exception | None=None): ...

class TokenExpiredError(HearthSdkError):
    def __init__(self, expired_at: int, message: str | None=None): ...

class TokenNotYetValidError(HearthSdkError):
    def __init__(self, not_before: int, message: str | None=None): ...

class TokenInvalidError(HearthSdkError):
    def __init__(self, reason: str): ...

class TokenIssuerError(HearthSdkError):
    def __init__(self, expected: str, actual: str): ...

class TokenAudienceError(HearthSdkError):
    def __init__(self, expected: str, actual: list[str]): ...

class IntrospectionError(HearthSdkError):
    def __init__(self, message: str, cause: Exception | None=None): ...

class RequiredActionError(HearthSdkError):
    def __init__(self, required_actions: list[str], message: str | None=None): ...

class AuthorizationModeMismatchError(HearthSdkError):
    def __init__(self, expected: str, actual: str): ...
```

### Requests and answers

```python
class BootstrapResponse(_SecretAnswer):
    admin_token: str = Field(repr=False)
    realm_id: str
    user_id: str
    access_token: str = Field(repr=False)
    refresh_token: str = Field(repr=False)

class User(BaseModel):
    id: str
    email: str | None = None
    display_name: str | None = None
    first_name: str | None = None
    last_name: str | None = None
    status: str
    created_at: int | None = None
    updated_at: int | None = None
    required_actions: list[str] = []

class CreateUserRequest(BaseModel):
    email: str | None = None
    display_name: str | None = None
    first_name: str | None = None
    last_name: str | None = None
    attributes: dict | None = None

class UpdateUserRequest(BaseModel):
    email: str | None = None
    display_name: str | None = None
    first_name: str | None = None
    last_name: str | None = None
    status: str | None = None
    attributes: dict | None = None
    clear_attributes: bool | None = None

class PageResponse(BaseModel, Generic[T]):
    items: list[T]
    next_cursor: str | None = None
    total: int | None = None

class Realm(BaseModel):
    id: str
    name: str
    status: str
    config: dict | None = None
    created_at: int | None = None
    updated_at: int | None = None

class UpdateRealmRequest(BaseModel):
    name: str | None = None
    config: dict | None = None
    status: str | None = None

class LoginBeginResult(BaseModel):
    authorization_url: str
    state: str
    code_verifier: str = Field(repr=False)

class TokenResponse(_SecretAnswer):
    access_token: str = Field(repr=False)
    token_type: str
    expires_in: int
    refresh_token: str | None = Field(default=None, repr=False)
    scope: str | None = None
    id_token: str | None = Field(default=None, repr=False)

class UserInfoResponse(BaseModel):
    sub: str
    email: str | None = None
    email_verified: bool | None = None
    name: str | None = None
    preferred_username: str | None = None
    permissions: list[str] | None = None
    roles: list[str] | None = None
    groups: list[str] | None = None

class MePermissionsResponse(BaseModel):
    permissions: list[str]
    roles: list[str]
    groups: list[str]

class OAuthClient(_SecretAnswer):
    id: str = Field(validation_alias='client_id')
    name: str = Field(validation_alias='client_name')
    redirect_uris: list[str] = []
    trust_level: str | None = None
    secret: str | None = Field(default=None, validation_alias=AliasChoices('client_secret', 'secret'), repr=False)

class RegisterClientRequest(BaseModel):
    name: str = Field(validation_alias='client_name', serialization_alias='client_name')
    redirect_uris: list[str] = []
    trust_level: str | None = None
    token_endpoint_auth_method: str | None = None

class CreateClientRequest(BaseModel):
    name: str = Field(validation_alias='client_name', serialization_alias='client_name')
    redirect_uris: list[str] = []
    grant_types: list[str] | None = None
    trust_level: str | None = None
    token_endpoint_auth_method: str | None = None

class UpdateClientRequest(BaseModel):
    name: str | None = Field(default=None, validation_alias='client_name', serialization_alias='client_name')
    redirect_uris: list[str] | None = None
    grant_types: list[str] | None = None
    trust_level: Literal['first_party', 'third_party'] | None = None
    access_token_authorization: Literal['embedded', 'introspection', 'decision'] | None = None

class Role(BaseModel):
    id: str
    name: str
    description: str | None = None
    realm_id: str | None = None
    permissions: list[str] = []
    parent_roles: list[str] = []
    scope_kind: str | None = None
    status: str | None = None
    yaml_managed: bool = False
    created_at: int | None = None
    updated_at: int | None = None

class CreateRoleRequest(BaseModel):
    name: str
    description: str | None = None
    permissions: list[str] | None = None
    parent_roles: list[str] | None = None
    scope_kind: str | None = None

class UpdateRoleRequest(BaseModel):
    name: str | None = None
    description: str | None = None
    permissions: list[str] | None = None
    parent_roles: list[str] | None = None
    scope_kind: str | None = None

class RoleSubject(BaseModel):
    type: str
    id: str

class RoleScope(BaseModel):
    type: str
    org_id: str | None = None

class RoleAssignment(BaseModel):
    id: str
    realm_id: str
    subject: RoleSubject
    role_id: str
    scope: RoleScope
    assigned_at: int
    assigned_by: str | None = None

class AssignUserRoleRequest(BaseModel):
    role_id: str
    org_id: str | None = None

class Group(BaseModel):
    id: str
    name: str
    slug: str | None = None
    description: str | None = None
    realm_id: str | None = None
    yaml_managed: bool = False
    created_at: int | None = None
    updated_at: int | None = None

class CreateGroupRequest(BaseModel):
    name: str
    slug: str
    description: str | None = None

class UpdateGroupRequest(BaseModel):
    name: str | None = None
    slug: str | None = None
    description: str | None = None

class Organization(BaseModel):
    id: str
    slug: str
    display_name: str
    status: str
    member_limit: int | None = None
    mfa_required: bool = False
    attributes: dict[str, str] = {}
    created_at: int | None = None
    updated_at: int | None = None

class CreateOrganizationRequest(BaseModel):
    slug: str
    display_name: str
    member_limit: int | None = None
    mfa_required: bool | None = None
    attributes: dict[str, str] | None = None

class UpdateOrganizationRequest(BaseModel):
    display_name: str | None = None
    status: str | None = None
    member_limit: int | None = None
    mfa_required: bool | None = None
    attributes: dict[str, str] | None = None

class OrganizationMember(BaseModel):
    user_id: str
    role: str
    joined_at: int

class AddMemberRequest(BaseModel):
    user_id: str
    role: str

class UpdateMemberRequest(BaseModel):
    role: str

class OrganizationInvitation(BaseModel):
    id: str
    email: str
    role: str
    status: str
    created_at: int
    expires_at: int
    email_sent: bool | None = None

class CreateInvitationRequest(BaseModel):
    email: str
    role: str

class Jwk(BaseModel):
    kty: str
    crv: str
    x: str
    kid: str
    use: str
    alg: str

class JwksDocument(BaseModel):
    keys: list[Jwk]

class IntrospectRequest(BaseModel):
    token: str = Field(repr=False)
    client_id: str
    client_secret: str | None = Field(default=None, repr=False)
    token_type_hint: str | None = None

class IntrospectResponse(BaseModel):
    active: StrictBool
    sub: str | None = None
    client_id: str | None = None
    scope: str | None = None
    exp: int | None = None
    iat: int | None = None
    token_type: str | None = None
    iss: str | None = None
    mode: str | None = None
    permissions: list[str] | None = None
    roles: list[str] | None = None
    groups: list[str] | None = None

class CheckPermissionRequest(BaseModel):
    permission: str
    organization_id: str | None = None
    resource: str | None = None

class CheckPermissionResponse(BaseModel):
    allowed: StrictBool
    sub: str | None = None
    permission: str | None = None

class PkcePair(BaseModel):
    code_verifier: str = Field(repr=False)
    code_challenge: str

class DeviceAuthorizationResponse(_SecretAnswer):
    device_code: str = Field(repr=False)
    user_code: str
    verification_uri: str
    expires_in: int
    interval: int = 5
    verification_uri_complete: str | None = None
```
<!-- api-reference:end -->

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
