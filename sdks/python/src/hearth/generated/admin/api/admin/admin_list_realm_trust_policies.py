from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_list_realm_trust_policies_response_200 import (
    AdminListRealmTrustPoliciesResponse200,
)
from typing import cast
from uuid import UUID


def _get_kwargs(
    realm_id: UUID,
) -> dict[str, Any]:

    _kwargs: dict[str, Any] = {
        "method": "get",
        "url": "/admin/realms/{realm_id}/cross-realm-policies".format(
            realm_id=quote(str(realm_id), safe=""),
        ),
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> AdminListRealmTrustPoliciesResponse200 | Any | None:
    if response.status_code == 200:
        response_200 = AdminListRealmTrustPoliciesResponse200.from_dict(response.json())

        return response_200

    if response.status_code == 403:
        response_403 = cast(Any, None)
        return response_403

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[AdminListRealmTrustPoliciesResponse200 | Any]:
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
) -> Response[AdminListRealmTrustPoliciesResponse200 | Any]:
    """List the trust policies of a realm

    Args:
        realm_id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminListRealmTrustPoliciesResponse200 | Any]
    """

    kwargs = _get_kwargs(
        realm_id=realm_id,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    realm_id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> AdminListRealmTrustPoliciesResponse200 | Any | None:
    """List the trust policies of a realm

    Args:
        realm_id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminListRealmTrustPoliciesResponse200 | Any
    """

    return sync_detailed(
        realm_id=realm_id,
        client=client,
    ).parsed


async def asyncio_detailed(
    realm_id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> Response[AdminListRealmTrustPoliciesResponse200 | Any]:
    """List the trust policies of a realm

    Args:
        realm_id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminListRealmTrustPoliciesResponse200 | Any]
    """

    kwargs = _get_kwargs(
        realm_id=realm_id,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    realm_id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> AdminListRealmTrustPoliciesResponse200 | Any | None:
    """List the trust policies of a realm

    Args:
        realm_id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminListRealmTrustPoliciesResponse200 | Any
    """

    return (
        await asyncio_detailed(
            realm_id=realm_id,
            client=client,
        )
    ).parsed
