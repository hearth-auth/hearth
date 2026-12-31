from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.cross_realm_policy_list import CrossRealmPolicyList
from ...models.rpc_status import RpcStatus
from typing import cast


def _get_kwargs(
    realm_id: str,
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
) -> CrossRealmPolicyList | RpcStatus | None:
    if response.status_code == 200:
        response_200 = CrossRealmPolicyList.from_dict(response.json())

        return response_200

    if response.status_code == 401:
        response_401 = RpcStatus.from_dict(response.json())

        return response_401

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[CrossRealmPolicyList | RpcStatus]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    realm_id: str,
    *,
    client: AuthenticatedClient,
) -> Response[CrossRealmPolicyList | RpcStatus]:
    """List the trust policies of a realm

     A policy says what an administrator of the system realm may do in this realm. A realm without a
    policy allows everything.

    Args:
        realm_id (str):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[CrossRealmPolicyList | RpcStatus]
    """

    kwargs = _get_kwargs(
        realm_id=realm_id,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    realm_id: str,
    *,
    client: AuthenticatedClient,
) -> CrossRealmPolicyList | RpcStatus | None:
    """List the trust policies of a realm

     A policy says what an administrator of the system realm may do in this realm. A realm without a
    policy allows everything.

    Args:
        realm_id (str):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        CrossRealmPolicyList | RpcStatus
    """

    return sync_detailed(
        realm_id=realm_id,
        client=client,
    ).parsed


async def asyncio_detailed(
    realm_id: str,
    *,
    client: AuthenticatedClient,
) -> Response[CrossRealmPolicyList | RpcStatus]:
    """List the trust policies of a realm

     A policy says what an administrator of the system realm may do in this realm. A realm without a
    policy allows everything.

    Args:
        realm_id (str):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[CrossRealmPolicyList | RpcStatus]
    """

    kwargs = _get_kwargs(
        realm_id=realm_id,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    realm_id: str,
    *,
    client: AuthenticatedClient,
) -> CrossRealmPolicyList | RpcStatus | None:
    """List the trust policies of a realm

     A policy says what an administrator of the system realm may do in this realm. A realm without a
    policy allows everything.

    Args:
        realm_id (str):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        CrossRealmPolicyList | RpcStatus
    """

    return (
        await asyncio_detailed(
            realm_id=realm_id,
            client=client,
        )
    ).parsed
