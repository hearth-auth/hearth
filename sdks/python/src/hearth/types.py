"""Hearth API request and response types."""

from typing import Any, Generic, Literal, TypeVar

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    field_serializer,
    field_validator,
)

T = TypeVar("T")

#: Controls how the SDK and middleware verify permissions for a given resource-server client.
#: Must be configured explicitly — the middleware will NOT silently fall back from one mode
#: to another based on what claims happen to be present in the token.
AccessTokenAuthorizationMode = Literal["embedded", "introspection", "decision"]


class _SecretAnswer(BaseModel):
    """An answer with secrets: a validation error must not quote the answer."""

    model_config = ConfigDict(hide_input_in_errors=True)


class BootstrapResponse(_SecretAnswer):
    admin_token: str = Field(repr=False)
    realm_id: str
    user_id: str
    access_token: str = Field(repr=False)
    refresh_token: str = Field(repr=False)


class User(BaseModel):
    """A user as ``/admin/users`` returns it (the proto ``User``)."""

    id: str
    email: str | None = None
    display_name: str | None = None
    first_name: str | None = None
    last_name: str | None = None
    #: The proto ``UserStatus`` name, e.g. ``USER_STATUS_ACTIVE``.
    status: str
    #: Microseconds since the Unix epoch.
    created_at: int | None = None
    #: Microseconds since the Unix epoch.
    updated_at: int | None = None
    required_actions: list[str] = []


class CreateUserRequest(BaseModel):
    """Body of ``POST /admin/users``. The route takes no password or username:
    it answers ``422`` to an unknown field."""

    email: str | None = None
    display_name: str | None = None
    first_name: str | None = None
    last_name: str | None = None
    attributes: dict | None = None


# Proto ``UserStatus`` names for the SDK's snake_case user statuses.
# ``PATCH /admin/users/{id}`` deserializes the proto ``UpdateUserRequest``: it
# answers ``invalid status`` for ``active``.
_PROTO_USER_STATUS = {
    "active": "USER_STATUS_ACTIVE",
    "disabled": "USER_STATUS_DISABLED",
    "pending_verification": "USER_STATUS_PENDING_VERIFICATION",
}


class UpdateUserRequest(BaseModel):
    email: str | None = None
    display_name: str | None = None
    first_name: str | None = None
    last_name: str | None = None
    #: ``active``, ``disabled`` or ``pending_verification`` (or the proto
    #: ``USER_STATUS_*`` name).
    status: str | None = None
    attributes: dict | None = None
    #: Remove every attribute before applying ``attributes``.
    clear_attributes: bool | None = None

    @field_serializer("status")
    def _serialize_status(self, value: str | None) -> str | None:
        if value is None:
            return None
        return _PROTO_USER_STATUS.get(value, value)


class PageResponse(BaseModel, Generic[T]):
    items: list[T]
    next_cursor: str | None = None
    total: int | None = None


class Realm(BaseModel):
    id: str
    name: str
    #: The proto ``RealmStatus`` name, e.g. ``REALM_STATUS_ACTIVE``.
    status: str
    config: dict | None = None
    #: Microseconds since the Unix epoch.
    created_at: int | None = None
    #: Microseconds since the Unix epoch.
    updated_at: int | None = None


class UpdateRealmRequest(BaseModel):
    name: str | None = None
    config: dict | None = None
    status: str | None = None


class LoginBeginResult(BaseModel):
    """Result of :meth:`~hearth.HearthClient.begin_login`.

    Redirect the browser to ``authorization_url``, then persist ``state`` and
    ``code_verifier`` in your session so they can be verified and supplied to
    :meth:`~hearth.HearthClient.complete_login` on the callback route.
    """

    authorization_url: str
    """Full PKCE authorization URL — redirect the browser here."""
    state: str
    """Random CSRF-protection value — verify against the callback ``state`` param."""
    code_verifier: str = Field(repr=False)
    """PKCE code verifier — pass to ``complete_login`` on the callback route."""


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


# Proto ``ClientTrustLevel`` names for the SDK's snake_case trust levels.
#
# ``POST /clients`` and ``POST /admin/applications`` deserialize the proto
# ``RegisterClientRequest``, whose ``trust_level`` is an enum: the server answers
# ``422 unknown variant`` for ``first_party``. ``PATCH /admin/applications/{id}``
# is the opposite — it reads the snake_case string.
_PROTO_TRUST_LEVEL = {
    "first_party": "CLIENT_TRUST_LEVEL_FIRST_PARTY",
    "third_party": "CLIENT_TRUST_LEVEL_THIRD_PARTY",
}


def _proto_trust_level(value: str | None) -> str | None:
    """Map ``first_party`` / ``third_party`` to the proto enum name.

    Any other value is sent unchanged, so the server rejects a typo instead of
    the SDK silently choosing a trust level.
    """
    if value is None:
        return None
    return _PROTO_TRUST_LEVEL.get(value, value)


class OAuthClient(_SecretAnswer):
    """An OAuth client.

    Every client route (``POST /clients`` and ``/admin/applications``) answers
    with the proto ``OAuthClient`` shape, so the wire keys are ``client_id`` /
    ``client_name``. ``id`` / ``name`` are only this model's attribute names
    (accepted as constructor keywords too); no Hearth route sends them.
    """

    model_config = ConfigDict(populate_by_name=True)

    id: str = Field(validation_alias="client_id")
    name: str = Field(validation_alias="client_name")
    redirect_uris: list[str] = []
    trust_level: str | None = None
    #: The generated secret (wire key ``client_secret``) — present only on the
    #: response that created a ``client_secret_basic`` / ``client_secret_post``
    #: client or regenerated its secret, never again. Store it on receipt.
    secret: str | None = Field(
        default=None,
        validation_alias=AliasChoices("client_secret", "secret"),
        repr=False,
    )


class RegisterClientRequest(BaseModel):
    """Body of ``POST /clients`` (the proto ``RegisterClientRequest``).

    ``name`` is sent as ``client_name`` — the server rejects an unknown ``name``
    key with ``422`` — and ``trust_level`` (``first_party`` / ``third_party``)
    as the proto enum name.
    """

    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(validation_alias="client_name", serialization_alias="client_name")
    redirect_uris: list[str] = []
    trust_level: str | None = None
    #: RFC 7591 §2: ``client_secret_basic`` / ``client_secret_post`` make the
    #: server generate the secret and return it once (``OAuthClient.secret``);
    #: ``private_key_jwt`` or ``none``. Omitted registers a public client.
    token_endpoint_auth_method: str | None = None

    @field_serializer("trust_level")
    def _serialize_trust_level(self, value: str | None) -> str | None:
        return _proto_trust_level(value)


class CreateClientRequest(BaseModel):
    """Body of ``POST /admin/applications`` (the proto ``RegisterClientRequest``).

    Same wire shape as :class:`RegisterClientRequest`: ``name`` is sent as
    ``client_name`` and ``trust_level`` as the proto enum name.
    """

    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(validation_alias="client_name", serialization_alias="client_name")
    redirect_uris: list[str] = []
    #: e.g. ``["authorization_code", "refresh_token"]`` or
    #: ``["client_credentials"]``. The server refuses a client with no usable
    #: grant (``400 HEARTH_INVALID_INPUT``).
    grant_types: list[str] | None = None
    trust_level: str | None = None
    #: RFC 7591 §2: ``client_secret_basic`` / ``client_secret_post`` make the
    #: server generate the secret and return it once (``OAuthClient.secret``);
    #: ``private_key_jwt`` or ``none``. Omitted registers a public client.
    token_endpoint_auth_method: str | None = None

    @field_serializer("trust_level")
    def _serialize_trust_level(self, value: str | None) -> str | None:
        return _proto_trust_level(value)


class UpdateClientRequest(BaseModel):
    """Body of ``PATCH /admin/applications/{id}``.

    ``name`` is sent as ``client_name``. ``trust_level`` (``first_party`` /
    ``third_party``) and ``access_token_authorization`` (``embedded`` /
    ``introspection`` / ``decision``) also accept their proto enum names, and
    are sent as the words this route reads.
    """

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = Field(
        default=None, validation_alias="client_name", serialization_alias="client_name"
    )
    redirect_uris: list[str] | None = None
    grant_types: list[str] | None = None
    trust_level: Literal["first_party", "third_party"] | None = None
    access_token_authorization: (
        Literal["embedded", "introspection", "decision"] | None
    ) = None

    @field_validator("trust_level", "access_token_authorization", mode="before")
    @classmethod
    def _word_of_proto_name(cls, value: Any) -> Any:
        if isinstance(value, str) and value.isupper():
            return value.removeprefix("CLIENT_TRUST_LEVEL_").lower()
        return value


class Role(BaseModel):
    """A realm-level role definition."""

    id: str
    name: str
    description: str | None = None
    realm_id: str | None = None
    permissions: list[str] = []
    #: Names of the roles this role inherits from.
    parent_roles: list[str] = []
    #: ``realm``, ``organization`` or ``any``.
    scope_kind: str | None = None
    status: str | None = None
    #: Declared in ``hearth.yaml`` (read-only through the API).
    yaml_managed: bool = False
    #: Microseconds since the Unix epoch.
    created_at: int | None = None
    #: Microseconds since the Unix epoch.
    updated_at: int | None = None


class CreateRoleRequest(BaseModel):
    """Request body for POST /admin/roles."""

    name: str
    description: str | None = None
    permissions: list[str] | None = None
    parent_roles: list[str] | None = None
    #: Where the role can be assigned: ``realm`` (the default), ``organization``
    #: or ``any``.
    scope_kind: str | None = None


class UpdateRoleRequest(BaseModel):
    """Request body for PATCH /admin/roles/{id}."""

    name: str | None = None
    description: str | None = None
    permissions: list[str] | None = None
    parent_roles: list[str] | None = None
    #: ``realm``, ``organization`` or ``any``.
    scope_kind: str | None = None


class RoleSubject(BaseModel):
    """Who holds a role: a user or a group."""

    #: ``user`` or ``group``.
    type: str
    id: str


class RoleScope(BaseModel):
    """Where a role holds: the whole realm or one organization."""

    #: ``realm`` or ``org``.
    type: str
    #: Set when ``type`` is ``org``.
    org_id: str | None = None


class RoleAssignment(BaseModel):
    """One role that a user or a group holds."""

    id: str
    realm_id: str
    subject: RoleSubject
    role_id: str
    scope: RoleScope
    #: Microseconds since the Unix epoch.
    assigned_at: int
    assigned_by: str | None = None


class AssignUserRoleRequest(BaseModel):
    """Request body for POST /admin/users/{id}/roles."""

    role_id: str
    #: Without it, the role holds in the whole realm.
    org_id: str | None = None


class Group(BaseModel):
    """A realm-level group definition."""

    id: str
    name: str
    slug: str | None = None
    description: str | None = None
    realm_id: str | None = None
    #: Declared in ``hearth.yaml`` (read-only through the API).
    yaml_managed: bool = False
    #: Microseconds since the Unix epoch.
    created_at: int | None = None
    #: Microseconds since the Unix epoch.
    updated_at: int | None = None


class CreateGroupRequest(BaseModel):
    """Request body for POST /admin/groups."""

    name: str
    #: URL-safe identifier, unique in the realm. Required by the server.
    slug: str
    description: str | None = None


class UpdateGroupRequest(BaseModel):
    """Request body for PATCH /admin/groups/{id}."""

    name: str | None = None
    slug: str | None = None
    description: str | None = None


class Organization(BaseModel):
    """An organization, as ``/admin/organizations`` returns it."""

    id: str
    slug: str
    display_name: str
    #: ``active``, ``suspended`` or ``archived``.
    status: str
    member_limit: int | None = None
    #: Members need MFA even where the realm does not require it.
    mfa_required: bool = False
    attributes: dict[str, str] = {}
    #: Microseconds since the Unix epoch.
    created_at: int | None = None
    #: Microseconds since the Unix epoch.
    updated_at: int | None = None


class CreateOrganizationRequest(BaseModel):
    """Request body for POST /admin/organizations."""

    slug: str
    display_name: str
    member_limit: int | None = None
    #: Default ``False``; it can only tighten the realm's MFA policy.
    mfa_required: bool | None = None
    attributes: dict[str, str] | None = None


class UpdateOrganizationRequest(BaseModel):
    """Request body for PATCH /admin/organizations/{id}.

    Fields left as ``None`` keep their value. The slug is immutable.
    """

    display_name: str | None = None
    #: ``active`` or ``suspended``.
    status: str | None = None
    member_limit: int | None = None
    mfa_required: bool | None = None
    #: Replaces the whole attribute map.
    attributes: dict[str, str] | None = None


class OrganizationMember(BaseModel):
    """A member of an organization."""

    user_id: str
    #: ``owner``, ``admin`` or ``member``.
    role: str
    #: Microseconds since the Unix epoch.
    joined_at: int


class AddMemberRequest(BaseModel):
    """Request body for POST /admin/organizations/{id}/members."""

    user_id: str
    #: ``owner``, ``admin`` or ``member``.
    role: str


class UpdateMemberRequest(BaseModel):
    """Request body for PATCH /admin/organizations/{id}/members/{user_id}."""

    #: ``owner``, ``admin`` or ``member``.
    role: str


class OrganizationInvitation(BaseModel):
    """An invitation to an organization."""

    id: str
    email: str
    #: ``owner``, ``admin`` or ``member``.
    role: str
    #: ``pending``, ``accepted``, ``revoked`` or ``expired``.
    status: str
    #: Microseconds since the Unix epoch.
    created_at: int
    #: Microseconds since the Unix epoch.
    expires_at: int
    #: Whether the email went out; only in the answer that made the invitation.
    email_sent: bool | None = None


class CreateInvitationRequest(BaseModel):
    """Request body for POST /admin/organizations/{id}/invitations."""

    email: str
    #: ``owner``, ``admin`` or ``member``.
    role: str


class Jwk(BaseModel):
    kty: str
    crv: str
    x: str
    kid: str
    use: str
    alg: str


class JwksDocument(BaseModel):
    """The realm's access-token keys.

    A key of another kind, such as the RSA key for ID tokens, is left out.
    """

    keys: list[Jwk]

    @field_validator("keys", mode="before")
    @classmethod
    def _only_ed25519(cls, keys: Any) -> Any:
        if not isinstance(keys, list):
            return keys
        return [
            key
            for key in keys
            if isinstance(key, Jwk)
            or (
                isinstance(key, dict)
                and key.get("kty") == "OKP"
                and key.get("crv") == "Ed25519"
            )
        ]


class IntrospectRequest(BaseModel):
    """Parameters for RFC 7662 token introspection (POST /realms/{realm_id}/introspect)."""

    token: str = Field(repr=False)
    client_id: str
    client_secret: str | None = Field(default=None, repr=False)
    token_type_hint: str | None = None


class IntrospectResponse(BaseModel):
    """RFC 7662 introspection response.

    The ``mode`` field echoes the ``access_token_authorization`` setting on the issuing
    OAuth client. Middleware MUST reject the token when ``mode`` differs from the
    configured ``expected_mode``.
    """

    active: StrictBool
    sub: str | None = None
    client_id: str | None = None
    scope: str | None = None
    exp: int | None = None
    iat: int | None = None
    token_type: str | None = None
    iss: str | None = None
    #: Access-token authorization mode of the client that asked.
    mode: str | None = None
    #: Live-resolved permission set (introspection/decision modes only).
    permissions: list[str] | None = None
    roles: list[str] | None = None
    groups: list[str] | None = None


class CheckPermissionRequest(BaseModel):
    """Parameters for POST /oauth/authorize (decision endpoint)."""

    permission: str
    organization_id: str | None = None
    resource: str | None = None


class CheckPermissionResponse(BaseModel):
    """Response from POST /oauth/authorize."""

    allowed: StrictBool
    sub: str | None = None
    permission: str | None = None


# ---------------------------------------------------------------------------
# PKCE (§7)
# ---------------------------------------------------------------------------


class PkcePair(BaseModel):
    """RFC 7636 S256 PKCE pair — verifier is secret, challenge is sent to server."""

    code_verifier: str = Field(repr=False)
    code_challenge: str


# ---------------------------------------------------------------------------
# Device Authorization Flow (§4.5.2)
# ---------------------------------------------------------------------------


class DeviceAuthorizationResponse(_SecretAnswer):
    """Response from the device authorization endpoint (RFC 8628)."""

    device_code: str = Field(repr=False)
    user_code: str
    verification_uri: str
    expires_in: int
    interval: int = 5
    verification_uri_complete: str | None = None
