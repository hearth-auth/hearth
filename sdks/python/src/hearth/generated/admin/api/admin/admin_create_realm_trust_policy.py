from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_create_realm_trust_policy_body import (
    AdminCreateRealmTrustPolicyBody,
)
from ...models.cross_realm_trust_policy import CrossRealmTrustPolicy
from typing import cast
from uuid import UUID


def _get_kwargs(
    realm_id: UUID,
    *,
    body: AdminCreateRealmTrustPolicyBody,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/realms/{realm_id}/cross-realm-policies".format(
            realm_id=quote(str(realm_id), safe=""),
        ),
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Any | CrossRealmTrustPolicy | None:
    if response.status_code == 201:
        response_201 = CrossRealmTrustPolicy.from_dict(response.json())

        return response_201

    if response.status_code == 400:
        response_400 = cast(Any, None)
        return response_400

    if response.status_code == 403:
        response_403 = cast(Any, None)
        return response_403

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[Any | CrossRealmTrustPolicy]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    realm_id: UUID,
    *,
    client: AuthenticatedClient | Client,
    body: AdminCreateRealmTrustPolicyBody,
) -> Response[Any | CrossRealmTrustPolicy]:
    """Add a trust policy to a realm

     Limits what the operators of the server may do in the realm. When the realm has a policy, an
    operator needs a token from `hearth admin token`.

    Args:
        realm_id (UUID):
        body (AdminCreateRealmTrustPolicyBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | CrossRealmTrustPolicy]
    """

    kwargs = _get_kwargs(
        realm_id=realm_id,
        body=body,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    realm_id: UUID,
    *,
    client: AuthenticatedClient | Client,
    body: AdminCreateRealmTrustPolicyBody,
) -> Any | CrossRealmTrustPolicy | None:
    """Add a trust policy to a realm

     Limits what the operators of the server may do in the realm. When the realm has a policy, an
    operator needs a token from `hearth admin token`.

    Args:
        realm_id (UUID):
        body (AdminCreateRealmTrustPolicyBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | CrossRealmTrustPolicy
    """

    return sync_detailed(
        realm_id=realm_id,
        client=client,
        body=body,
    ).parsed


async def asyncio_detailed(
    realm_id: UUID,
    *,
    client: AuthenticatedClient | Client,
    body: AdminCreateRealmTrustPolicyBody,
) -> Response[Any | CrossRealmTrustPolicy]:
    """Add a trust policy to a realm

     Limits what the operators of the server may do in the realm. When the realm has a policy, an
    operator needs a token from `hearth admin token`.

    Args:
        realm_id (UUID):
        body (AdminCreateRealmTrustPolicyBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | CrossRealmTrustPolicy]
    """

    kwargs = _get_kwargs(
        realm_id=realm_id,
        body=body,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    realm_id: UUID,
    *,
    client: AuthenticatedClient | Client,
    body: AdminCreateRealmTrustPolicyBody,
) -> Any | CrossRealmTrustPolicy | None:
    """Add a trust policy to a realm

     Limits what the operators of the server may do in the realm. When the realm has a policy, an
    operator needs a token from `hearth admin token`.

    Args:
        realm_id (UUID):
        body (AdminCreateRealmTrustPolicyBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | CrossRealmTrustPolicy
    """

    return (
        await asyncio_detailed(
            realm_id=realm_id,
            client=client,
            body=body,
        )
    ).parsed
