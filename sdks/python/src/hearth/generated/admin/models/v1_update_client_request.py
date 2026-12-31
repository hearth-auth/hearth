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

if TYPE_CHECKING:
    from ..models.v1_update_client_request_jwks_type_0 import (
        V1UpdateClientRequestJwksType0,
    )


T = TypeVar("T", bound="V1UpdateClientRequest")


@_attrs_define
class V1UpdateClientRequest:
    """Request to update an existing OAuth 2.0 client.

    Attributes:
        client_name (str | Unset):
        redirect_uris (list[str] | Unset):
        grant_types (list[str] | Unset):
        access_token_authorization (V1AccessTokenAuthorization | Unset): Controls how access-token authorization data is
            exposed to resource servers.

             - EMBEDDED: Permissions, roles, and groups are embedded in the JWT at issuance (default).
             - INTROSPECTION: JWT carries only identity claims; resource servers call /introspect.
             - DECISION: JWT carries only identity claims; resource servers call POST /oauth/authorize.
        trust_level (V1ClientTrustLevel | Unset): Controls whether a client is trusted as a first-party application.

            FirstParty clients skip the consent screen and receive the full
            `permissions`, `roles`, and `groups` claims in issued JWTs.  ThirdParty
            clients are shown the consent screen and do not receive those claims.
            Unspecified defaults to ThirdParty on the DCR path; on the authenticated
            admin path the caller must pass FIRST_PARTY explicitly to grant first-party
            trust.
        id_token_signed_response_alg (str | Unset): ID-token signing algorithm: "RS256" or "EdDSA". Omit to leave
            unchanged.
        backchannel_logout_uri (None | str | Unset): Where Hearth sends a logout token when a session of this client
            ends. Null removes it.
        frontchannel_logout_uri (None | str | Unset): The page of this client that Hearth loads in the browser at sign-
            out. Null removes it.
        post_logout_redirect_uris (list[str] | Unset): The addresses this client may send a user to after sign-out
        token_exchange_clients (list[str] | Unset): The clients that may exchange a token of this client
        require_consent (bool | Unset): Whether a user is asked for consent before this client gets a token
        mfa_required (bool | Unset): Whether a sign-in to this client needs a second factor
        cors_origins (list[str] | Unset): The web origins that may call Hearth from a browser for this client
        assertion_public_key (None | str | Unset): The Ed25519 public key (base64url) for `private_key_jwt`. Null
            removes it.
        jwks (None | Unset | V1UpdateClientRequestJwksType0): A JSON Web Key Set for `private_key_jwt`. Null removes it.
        dpop_bound_access_tokens (bool | Unset): Whether every token of this client must be bound to a DPoP key
        require_pkce (bool | Unset): Whether an authorization request must carry a PKCE S256 challenge
    """

    client_name: str | Unset = UNSET
    redirect_uris: list[str] | Unset = UNSET
    grant_types: list[str] | Unset = UNSET
    access_token_authorization: V1AccessTokenAuthorization | Unset = UNSET
    trust_level: V1ClientTrustLevel | Unset = UNSET
    id_token_signed_response_alg: str | Unset = UNSET
    backchannel_logout_uri: None | str | Unset = UNSET
    frontchannel_logout_uri: None | str | Unset = UNSET
    post_logout_redirect_uris: list[str] | Unset = UNSET
    token_exchange_clients: list[str] | Unset = UNSET
    require_consent: bool | Unset = UNSET
    mfa_required: bool | Unset = UNSET
    cors_origins: list[str] | Unset = UNSET
    assertion_public_key: None | str | Unset = UNSET
    jwks: None | Unset | V1UpdateClientRequestJwksType0 = UNSET
    dpop_bound_access_tokens: bool | Unset = UNSET
    require_pkce: bool | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        from ..models.v1_update_client_request_jwks_type_0 import (
            V1UpdateClientRequestJwksType0,
        )  # noqa: PLC0415

        client_name = self.client_name

        redirect_uris: list[str] | Unset = UNSET
        if not isinstance(self.redirect_uris, Unset):
            redirect_uris = self.redirect_uris

        grant_types: list[str] | Unset = UNSET
        if not isinstance(self.grant_types, Unset):
            grant_types = self.grant_types

        access_token_authorization: str | Unset = UNSET
        if not isinstance(self.access_token_authorization, Unset):
            access_token_authorization = self.access_token_authorization.value

        trust_level: str | Unset = UNSET
        if not isinstance(self.trust_level, Unset):
            trust_level = self.trust_level.value

        id_token_signed_response_alg = self.id_token_signed_response_alg

        backchannel_logout_uri: None | str | Unset
        if isinstance(self.backchannel_logout_uri, Unset):
            backchannel_logout_uri = UNSET
        else:
            backchannel_logout_uri = self.backchannel_logout_uri

        frontchannel_logout_uri: None | str | Unset
        if isinstance(self.frontchannel_logout_uri, Unset):
            frontchannel_logout_uri = UNSET
        else:
            frontchannel_logout_uri = self.frontchannel_logout_uri

        post_logout_redirect_uris: list[str] | Unset = UNSET
        if not isinstance(self.post_logout_redirect_uris, Unset):
            post_logout_redirect_uris = self.post_logout_redirect_uris

        token_exchange_clients: list[str] | Unset = UNSET
        if not isinstance(self.token_exchange_clients, Unset):
            token_exchange_clients = self.token_exchange_clients

        require_consent = self.require_consent

        mfa_required = self.mfa_required

        cors_origins: list[str] | Unset = UNSET
        if not isinstance(self.cors_origins, Unset):
            cors_origins = self.cors_origins

        assertion_public_key: None | str | Unset
        if isinstance(self.assertion_public_key, Unset):
            assertion_public_key = UNSET
        else:
            assertion_public_key = self.assertion_public_key

        jwks: dict[str, Any] | None | Unset
        if isinstance(self.jwks, Unset):
            jwks = UNSET
        elif isinstance(self.jwks, V1UpdateClientRequestJwksType0):
            jwks = self.jwks.to_dict()
        else:
            jwks = self.jwks

        dpop_bound_access_tokens = self.dpop_bound_access_tokens

        require_pkce = self.require_pkce

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update({})
        if client_name is not UNSET:
            field_dict["client_name"] = client_name
        if redirect_uris is not UNSET:
            field_dict["redirect_uris"] = redirect_uris
        if grant_types is not UNSET:
            field_dict["grant_types"] = grant_types
        if access_token_authorization is not UNSET:
            field_dict["access_token_authorization"] = access_token_authorization
        if trust_level is not UNSET:
            field_dict["trust_level"] = trust_level
        if id_token_signed_response_alg is not UNSET:
            field_dict["id_token_signed_response_alg"] = id_token_signed_response_alg
        if backchannel_logout_uri is not UNSET:
            field_dict["backchannel_logout_uri"] = backchannel_logout_uri
        if frontchannel_logout_uri is not UNSET:
            field_dict["frontchannel_logout_uri"] = frontchannel_logout_uri
        if post_logout_redirect_uris is not UNSET:
            field_dict["post_logout_redirect_uris"] = post_logout_redirect_uris
        if token_exchange_clients is not UNSET:
            field_dict["token_exchange_clients"] = token_exchange_clients
        if require_consent is not UNSET:
            field_dict["require_consent"] = require_consent
        if mfa_required is not UNSET:
            field_dict["mfa_required"] = mfa_required
        if cors_origins is not UNSET:
            field_dict["cors_origins"] = cors_origins
        if assertion_public_key is not UNSET:
            field_dict["assertion_public_key"] = assertion_public_key
        if jwks is not UNSET:
            field_dict["jwks"] = jwks
        if dpop_bound_access_tokens is not UNSET:
            field_dict["dpop_bound_access_tokens"] = dpop_bound_access_tokens
        if require_pkce is not UNSET:
            field_dict["require_pkce"] = require_pkce

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.v1_update_client_request_jwks_type_0 import (
            V1UpdateClientRequestJwksType0,
        )  # noqa: PLC0415

        d = dict(src_dict)
        client_name = d.pop("client_name", UNSET)

        redirect_uris = cast(list[str], d.pop("redirect_uris", UNSET))

        grant_types = cast(list[str], d.pop("grant_types", UNSET))

        _access_token_authorization = d.pop("access_token_authorization", UNSET)
        access_token_authorization: V1AccessTokenAuthorization | Unset
        if isinstance(_access_token_authorization, Unset):
            access_token_authorization = UNSET
        else:
            access_token_authorization = V1AccessTokenAuthorization(
                _access_token_authorization
            )

        _trust_level = d.pop("trust_level", UNSET)
        trust_level: V1ClientTrustLevel | Unset
        if isinstance(_trust_level, Unset):
            trust_level = UNSET
        else:
            trust_level = V1ClientTrustLevel(_trust_level)

        id_token_signed_response_alg = d.pop("id_token_signed_response_alg", UNSET)

        def _parse_backchannel_logout_uri(data: object) -> None | str | Unset:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            return cast(None | str | Unset, data)

        backchannel_logout_uri = _parse_backchannel_logout_uri(
            d.pop("backchannel_logout_uri", UNSET)
        )

        def _parse_frontchannel_logout_uri(data: object) -> None | str | Unset:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            return cast(None | str | Unset, data)

        frontchannel_logout_uri = _parse_frontchannel_logout_uri(
            d.pop("frontchannel_logout_uri", UNSET)
        )

        post_logout_redirect_uris = cast(
            list[str], d.pop("post_logout_redirect_uris", UNSET)
        )

        token_exchange_clients = cast(list[str], d.pop("token_exchange_clients", UNSET))

        require_consent = d.pop("require_consent", UNSET)

        mfa_required = d.pop("mfa_required", UNSET)

        cors_origins = cast(list[str], d.pop("cors_origins", UNSET))

        def _parse_assertion_public_key(data: object) -> None | str | Unset:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            return cast(None | str | Unset, data)

        assertion_public_key = _parse_assertion_public_key(
            d.pop("assertion_public_key", UNSET)
        )

        def _parse_jwks(data: object) -> None | Unset | V1UpdateClientRequestJwksType0:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            try:
                if not isinstance(data, dict):
                    raise TypeError()
                jwks_type_0 = V1UpdateClientRequestJwksType0.from_dict(data)

                return jwks_type_0
            except (TypeError, ValueError, AttributeError, KeyError):
                pass
            return cast(None | Unset | V1UpdateClientRequestJwksType0, data)

        jwks = _parse_jwks(d.pop("jwks", UNSET))

        dpop_bound_access_tokens = d.pop("dpop_bound_access_tokens", UNSET)

        require_pkce = d.pop("require_pkce", UNSET)

        v1_update_client_request = cls(
            client_name=client_name,
            redirect_uris=redirect_uris,
            grant_types=grant_types,
            access_token_authorization=access_token_authorization,
            trust_level=trust_level,
            id_token_signed_response_alg=id_token_signed_response_alg,
            backchannel_logout_uri=backchannel_logout_uri,
            frontchannel_logout_uri=frontchannel_logout_uri,
            post_logout_redirect_uris=post_logout_redirect_uris,
            token_exchange_clients=token_exchange_clients,
            require_consent=require_consent,
            mfa_required=mfa_required,
            cors_origins=cors_origins,
            assertion_public_key=assertion_public_key,
            jwks=jwks,
            dpop_bound_access_tokens=dpop_bound_access_tokens,
            require_pkce=require_pkce,
        )

        v1_update_client_request.additional_properties = d
        return v1_update_client_request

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
