from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..models.v1_access_token_authorization import V1AccessTokenAuthorization
from ..models.v1_client_trust_level import V1ClientTrustLevel
from ..models.v1_register_client_request_response_types_item import (
    V1RegisterClientRequestResponseTypesItem,
)
from ..models.v1_register_client_request_token_endpoint_auth_method import (
    V1RegisterClientRequestTokenEndpointAuthMethod,
)
from ..types import UNSET, Unset
from typing import cast

if TYPE_CHECKING:
    from ..models.v1_register_client_request_jwks_type_0 import (
        V1RegisterClientRequestJwksType0,
    )


T = TypeVar("T", bound="V1RegisterClientRequest")


@_attrs_define
class V1RegisterClientRequest:
    """Request to register a new OAuth 2.0 client.

    Attributes:
        client_name (str | Unset):
        redirect_uris (list[str] | Unset):
        client_secret (str | Unset): Refused. The server makes the secret and returns it once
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
        id_token_signed_response_alg (str | Unset): JWS algorithm for this client's ID tokens (OIDC Dynamic Client
            Registration 1.0 s2): "RS256" or "EdDSA"; anything else is rejected.
            Omitted means RS256 on the dynamic registration path (the OIDC default)
            and EdDSA on the authenticated admin path. Only ID tokens are affected;
            access and refresh tokens are always EdDSA.
        token_endpoint_auth_method (V1RegisterClientRequestTokenEndpointAuthMethod | Unset): How the client
            authenticates at the token endpoint (RFC 7591 s2):
            "client_secret_basic", "client_secret_post", "private_key_jwt" or "none".
            On the authenticated admin create paths (POST /admin/applications,
            POST /clients, gRPC CreateApplication and RegisterClient) a
            "client_secret_*" value creates a confidential client whose secret Hearth
            generates (256 bits from the OS CSPRNG) and returns exactly once, in the
            response's client_secret. Only a hash is stored. "private_key_jwt"
            requires jwks. Omitted or "none" registers a public client (or a
            private_key_jwt client when jwks is given).
        response_types (list[V1RegisterClientRequestResponseTypesItem] | Unset):
        jwks (None | Unset | V1RegisterClientRequestJwksType0): The public keys (JSON Web Key Set) for `private_key_jwt`
        jwks_uri (str | Unset): Recorded, but not fetched. `private_key_jwt` needs `jwks`
        dpop_bound_access_tokens (bool | Unset):
        require_pkce (bool | Unset):
    """

    client_name: str | Unset = UNSET
    redirect_uris: list[str] | Unset = UNSET
    client_secret: str | Unset = UNSET
    grant_types: list[str] | Unset = UNSET
    access_token_authorization: V1AccessTokenAuthorization | Unset = UNSET
    trust_level: V1ClientTrustLevel | Unset = UNSET
    id_token_signed_response_alg: str | Unset = UNSET
    token_endpoint_auth_method: (
        V1RegisterClientRequestTokenEndpointAuthMethod | Unset
    ) = UNSET
    response_types: list[V1RegisterClientRequestResponseTypesItem] | Unset = UNSET
    jwks: None | Unset | V1RegisterClientRequestJwksType0 = UNSET
    jwks_uri: str | Unset = UNSET
    dpop_bound_access_tokens: bool | Unset = UNSET
    require_pkce: bool | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        from ..models.v1_register_client_request_jwks_type_0 import (
            V1RegisterClientRequestJwksType0,
        )  # noqa: PLC0415

        client_name = self.client_name

        redirect_uris: list[str] | Unset = UNSET
        if not isinstance(self.redirect_uris, Unset):
            redirect_uris = self.redirect_uris

        client_secret = self.client_secret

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

        token_endpoint_auth_method: str | Unset = UNSET
        if not isinstance(self.token_endpoint_auth_method, Unset):
            token_endpoint_auth_method = self.token_endpoint_auth_method.value

        response_types: list[str] | Unset = UNSET
        if not isinstance(self.response_types, Unset):
            response_types = []
            for response_types_item_data in self.response_types:
                response_types_item = response_types_item_data.value
                response_types.append(response_types_item)

        jwks: dict[str, Any] | None | Unset
        if isinstance(self.jwks, Unset):
            jwks = UNSET
        elif isinstance(self.jwks, V1RegisterClientRequestJwksType0):
            jwks = self.jwks.to_dict()
        else:
            jwks = self.jwks

        jwks_uri = self.jwks_uri

        dpop_bound_access_tokens = self.dpop_bound_access_tokens

        require_pkce = self.require_pkce

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update({})
        if client_name is not UNSET:
            field_dict["client_name"] = client_name
        if redirect_uris is not UNSET:
            field_dict["redirect_uris"] = redirect_uris
        if client_secret is not UNSET:
            field_dict["client_secret"] = client_secret
        if grant_types is not UNSET:
            field_dict["grant_types"] = grant_types
        if access_token_authorization is not UNSET:
            field_dict["access_token_authorization"] = access_token_authorization
        if trust_level is not UNSET:
            field_dict["trust_level"] = trust_level
        if id_token_signed_response_alg is not UNSET:
            field_dict["id_token_signed_response_alg"] = id_token_signed_response_alg
        if token_endpoint_auth_method is not UNSET:
            field_dict["token_endpoint_auth_method"] = token_endpoint_auth_method
        if response_types is not UNSET:
            field_dict["response_types"] = response_types
        if jwks is not UNSET:
            field_dict["jwks"] = jwks
        if jwks_uri is not UNSET:
            field_dict["jwks_uri"] = jwks_uri
        if dpop_bound_access_tokens is not UNSET:
            field_dict["dpop_bound_access_tokens"] = dpop_bound_access_tokens
        if require_pkce is not UNSET:
            field_dict["require_pkce"] = require_pkce

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.v1_register_client_request_jwks_type_0 import (
            V1RegisterClientRequestJwksType0,
        )  # noqa: PLC0415

        d = dict(src_dict)
        client_name = d.pop("client_name", UNSET)

        redirect_uris = cast(list[str], d.pop("redirect_uris", UNSET))

        client_secret = d.pop("client_secret", UNSET)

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

        _token_endpoint_auth_method = d.pop("token_endpoint_auth_method", UNSET)
        token_endpoint_auth_method: (
            V1RegisterClientRequestTokenEndpointAuthMethod | Unset
        )
        if isinstance(_token_endpoint_auth_method, Unset):
            token_endpoint_auth_method = UNSET
        else:
            token_endpoint_auth_method = V1RegisterClientRequestTokenEndpointAuthMethod(
                _token_endpoint_auth_method
            )

        _response_types = d.pop("response_types", UNSET)
        response_types: list[V1RegisterClientRequestResponseTypesItem] | Unset = UNSET
        if _response_types is not UNSET:
            response_types = []
            for response_types_item_data in _response_types:
                response_types_item = V1RegisterClientRequestResponseTypesItem(
                    response_types_item_data
                )

                response_types.append(response_types_item)

        def _parse_jwks(
            data: object,
        ) -> None | Unset | V1RegisterClientRequestJwksType0:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            try:
                if not isinstance(data, dict):
                    raise TypeError()
                jwks_type_0 = V1RegisterClientRequestJwksType0.from_dict(data)

                return jwks_type_0
            except (TypeError, ValueError, AttributeError, KeyError):
                pass
            return cast(None | Unset | V1RegisterClientRequestJwksType0, data)

        jwks = _parse_jwks(d.pop("jwks", UNSET))

        jwks_uri = d.pop("jwks_uri", UNSET)

        dpop_bound_access_tokens = d.pop("dpop_bound_access_tokens", UNSET)

        require_pkce = d.pop("require_pkce", UNSET)

        v1_register_client_request = cls(
            client_name=client_name,
            redirect_uris=redirect_uris,
            client_secret=client_secret,
            grant_types=grant_types,
            access_token_authorization=access_token_authorization,
            trust_level=trust_level,
            id_token_signed_response_alg=id_token_signed_response_alg,
            token_endpoint_auth_method=token_endpoint_auth_method,
            response_types=response_types,
            jwks=jwks,
            jwks_uri=jwks_uri,
            dpop_bound_access_tokens=dpop_bound_access_tokens,
            require_pkce=require_pkce,
        )

        v1_register_client_request.additional_properties = d
        return v1_register_client_request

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
