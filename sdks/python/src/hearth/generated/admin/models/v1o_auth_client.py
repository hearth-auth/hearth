from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..models.v1_access_token_authorization import V1AccessTokenAuthorization
from ..models.v1_client_trust_level import V1ClientTrustLevel
from ..types import UNSET, Unset
from typing import cast


T = TypeVar("T", bound="V1OAuthClient")


@_attrs_define
class V1OAuthClient:
    """A registered OAuth 2.0 client.

    Attributes:
        client_id (str | Unset):
        client_name (str | Unset):
        redirect_uris (list[str] | Unset):
        created_at (int | Unset):
        is_confidential (bool | Unset):
        grant_types (list[str] | Unset):
        access_token_authorization (V1AccessTokenAuthorization | Unset): Controls how access-token authorization data is
            exposed to resource servers.

             - EMBEDDED: Permissions, roles, and groups are embedded in the JWT at issuance (default).
             - INTROSPECTION: JWT carries only identity claims; resource servers call /introspect.
             - DECISION: JWT carries only identity claims; resource servers call POST /oauth/authorize.
        id_token_signed_response_alg (str | Unset): The algorithm this client's ID tokens are signed with: "RS256" or
            "EdDSA".
        client_secret (str | Unset): The client secret Hearth generated for a confidential client. Present
            only in the response that created the client (token_endpoint_auth_method
            "client_secret_basic" or "client_secret_post"); never returned again.
            Store it on receipt: Hearth keeps only its hash. Also set, once, by
            RegenerateApplicationSecret.
        dpop_bound_access_tokens (bool | Unset): RFC 9449 s5.2: when true, every token request from this client must
            carry
            a DPoP proof, and every token it gets is bound to the proof's key.
        require_pkce (bool | Unset): When true (the default), every authorization request from this client
            must carry a PKCE S256 code_challenge. Only a confidential client can
            have false; a public client always needs PKCE. Always set in a response.
        trust_level (V1ClientTrustLevel | Unset): Controls whether a client is trusted as a first-party application.

            FirstParty clients skip the consent screen and receive the full
            `permissions`, `roles`, and `groups` claims in issued JWTs.  ThirdParty
            clients are shown the consent screen and do not receive those claims.
            Unspecified defaults to ThirdParty on the DCR path; on the authenticated
            admin path the caller must pass FIRST_PARTY explicitly to grant first-party
            trust.
        require_consent (bool | Unset): Whether a user is asked for consent before this client gets a token.
        backchannel_logout_uri (str | Unset): Where Hearth sends a logout token when a session of this client ends.
        frontchannel_logout_uri (str | Unset): The page of this client that Hearth loads in the browser at sign-out.
        post_logout_redirect_uris (list[str] | Unset): The addresses this client may send a user to after sign-out.
        slug (str | Unset): The name of this client in hearth.yaml and in claim rules.
        declared_scopes (list[str] | Unset): The scopes this client may ask for. Empty means no limit of its own.
    """

    client_id: str | Unset = UNSET
    client_name: str | Unset = UNSET
    redirect_uris: list[str] | Unset = UNSET
    created_at: int | Unset = UNSET
    is_confidential: bool | Unset = UNSET
    grant_types: list[str] | Unset = UNSET
    access_token_authorization: V1AccessTokenAuthorization | Unset = UNSET
    id_token_signed_response_alg: str | Unset = UNSET
    client_secret: str | Unset = UNSET
    dpop_bound_access_tokens: bool | Unset = UNSET
    require_pkce: bool | Unset = UNSET
    trust_level: V1ClientTrustLevel | Unset = UNSET
    require_consent: bool | Unset = UNSET
    backchannel_logout_uri: str | Unset = UNSET
    frontchannel_logout_uri: str | Unset = UNSET
    post_logout_redirect_uris: list[str] | Unset = UNSET
    slug: str | Unset = UNSET
    declared_scopes: list[str] | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        client_id = self.client_id

        client_name = self.client_name

        redirect_uris: list[str] | Unset = UNSET
        if not isinstance(self.redirect_uris, Unset):
            redirect_uris = self.redirect_uris

        created_at = self.created_at

        is_confidential = self.is_confidential

        grant_types: list[str] | Unset = UNSET
        if not isinstance(self.grant_types, Unset):
            grant_types = self.grant_types

        access_token_authorization: str | Unset = UNSET
        if not isinstance(self.access_token_authorization, Unset):
            access_token_authorization = self.access_token_authorization.value

        id_token_signed_response_alg = self.id_token_signed_response_alg

        client_secret = self.client_secret

        dpop_bound_access_tokens = self.dpop_bound_access_tokens

        require_pkce = self.require_pkce

        trust_level: str | Unset = UNSET
        if not isinstance(self.trust_level, Unset):
            trust_level = self.trust_level.value

        require_consent = self.require_consent

        backchannel_logout_uri = self.backchannel_logout_uri

        frontchannel_logout_uri = self.frontchannel_logout_uri

        post_logout_redirect_uris: list[str] | Unset = UNSET
        if not isinstance(self.post_logout_redirect_uris, Unset):
            post_logout_redirect_uris = self.post_logout_redirect_uris

        slug = self.slug

        declared_scopes: list[str] | Unset = UNSET
        if not isinstance(self.declared_scopes, Unset):
            declared_scopes = self.declared_scopes

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update({})
        if client_id is not UNSET:
            field_dict["client_id"] = client_id
        if client_name is not UNSET:
            field_dict["client_name"] = client_name
        if redirect_uris is not UNSET:
            field_dict["redirect_uris"] = redirect_uris
        if created_at is not UNSET:
            field_dict["created_at"] = created_at
        if is_confidential is not UNSET:
            field_dict["is_confidential"] = is_confidential
        if grant_types is not UNSET:
            field_dict["grant_types"] = grant_types
        if access_token_authorization is not UNSET:
            field_dict["access_token_authorization"] = access_token_authorization
        if id_token_signed_response_alg is not UNSET:
            field_dict["id_token_signed_response_alg"] = id_token_signed_response_alg
        if client_secret is not UNSET:
            field_dict["client_secret"] = client_secret
        if dpop_bound_access_tokens is not UNSET:
            field_dict["dpop_bound_access_tokens"] = dpop_bound_access_tokens
        if require_pkce is not UNSET:
            field_dict["require_pkce"] = require_pkce
        if trust_level is not UNSET:
            field_dict["trust_level"] = trust_level
        if require_consent is not UNSET:
            field_dict["require_consent"] = require_consent
        if backchannel_logout_uri is not UNSET:
            field_dict["backchannel_logout_uri"] = backchannel_logout_uri
        if frontchannel_logout_uri is not UNSET:
            field_dict["frontchannel_logout_uri"] = frontchannel_logout_uri
        if post_logout_redirect_uris is not UNSET:
            field_dict["post_logout_redirect_uris"] = post_logout_redirect_uris
        if slug is not UNSET:
            field_dict["slug"] = slug
        if declared_scopes is not UNSET:
            field_dict["declared_scopes"] = declared_scopes

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        client_id = d.pop("client_id", UNSET)

        client_name = d.pop("client_name", UNSET)

        redirect_uris = cast(list[str], d.pop("redirect_uris", UNSET))

        created_at = d.pop("created_at", UNSET)

        is_confidential = d.pop("is_confidential", UNSET)

        grant_types = cast(list[str], d.pop("grant_types", UNSET))

        _access_token_authorization = d.pop("access_token_authorization", UNSET)
        access_token_authorization: V1AccessTokenAuthorization | Unset
        if isinstance(_access_token_authorization, Unset):
            access_token_authorization = UNSET
        else:
            access_token_authorization = V1AccessTokenAuthorization(
                _access_token_authorization
            )

        id_token_signed_response_alg = d.pop("id_token_signed_response_alg", UNSET)

        client_secret = d.pop("client_secret", UNSET)

        dpop_bound_access_tokens = d.pop("dpop_bound_access_tokens", UNSET)

        require_pkce = d.pop("require_pkce", UNSET)

        _trust_level = d.pop("trust_level", UNSET)
        trust_level: V1ClientTrustLevel | Unset
        if isinstance(_trust_level, Unset):
            trust_level = UNSET
        else:
            trust_level = V1ClientTrustLevel(_trust_level)

        require_consent = d.pop("require_consent", UNSET)

        backchannel_logout_uri = d.pop("backchannel_logout_uri", UNSET)

        frontchannel_logout_uri = d.pop("frontchannel_logout_uri", UNSET)

        post_logout_redirect_uris = cast(
            list[str], d.pop("post_logout_redirect_uris", UNSET)
        )

        slug = d.pop("slug", UNSET)

        declared_scopes = cast(list[str], d.pop("declared_scopes", UNSET))

        v1o_auth_client = cls(
            client_id=client_id,
            client_name=client_name,
            redirect_uris=redirect_uris,
            created_at=created_at,
            is_confidential=is_confidential,
            grant_types=grant_types,
            access_token_authorization=access_token_authorization,
            id_token_signed_response_alg=id_token_signed_response_alg,
            client_secret=client_secret,
            dpop_bound_access_tokens=dpop_bound_access_tokens,
            require_pkce=require_pkce,
            trust_level=trust_level,
            require_consent=require_consent,
            backchannel_logout_uri=backchannel_logout_uri,
            frontchannel_logout_uri=frontchannel_logout_uri,
            post_logout_redirect_uris=post_logout_redirect_uris,
            slug=slug,
            declared_scopes=declared_scopes,
        )

        v1o_auth_client.additional_properties = d
        return v1o_auth_client

    @property
    def additional_keys(self) -> list[str]:
        return list(self.additional_properties.keys())

    def __getitem__(self, key: str) -> Any:
        return self.additional_properties[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self.additional_properties[key] = value

    def __delitem__(self, key: str) -> None:
        del self.additional_properties[key]

    def __contains__(self, key: str) -> bool:
        return key in self.additional_properties
