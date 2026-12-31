from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_list_webhooks_response_200 import AdminListWebhooksResponse200
from ...models.rpc_status import RpcStatus
from ...types import UNSET, Unset
from typing import cast


def _get_kwargs(
    *,
    enabled_only: bool | Unset = False,
) -> dict[str, Any]:

    params: dict[str, Any] = {}

    params["enabled_only"] = enabled_only

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "get",
        "url": "/admin/webhooks",
        "params": params,
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> AdminListWebhooksResponse200 | RpcStatus | None:
    if response.status_code == 200:
        response_200 = AdminListWebhooksResponse200.from_dict(response.json())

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
) -> Response[AdminListWebhooksResponse200 | RpcStatus]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient,
    enabled_only: bool | Unset = False,
) -> Response[AdminListWebhooksResponse200 | RpcStatus]:
    """List webhooks

    Args:
        enabled_only (bool | Unset):  Default: False.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminListWebhooksResponse200 | RpcStatus]
    """

    kwargs = _get_kwargs(
        enabled_only=enabled_only,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    *,
    client: AuthenticatedClient,
    enabled_only: bool | Unset = False,
) -> AdminListWebhooksResponse200 | RpcStatus | None:
    """List webhooks

    Args:
        enabled_only (bool | Unset):  Default: False.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminListWebhooksResponse200 | RpcStatus
    """

    return sync_detailed(
        client=client,
        enabled_only=enabled_only,
    ).parsed


async def asyncio_detailed(
    *,
    client: AuthenticatedClient,
    enabled_only: bool | Unset = False,
) -> Response[AdminListWebhooksResponse200 | RpcStatus]:
    """List webhooks

    Args:
        enabled_only (bool | Unset):  Default: False.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminListWebhooksResponse200 | RpcStatus]
    """

    kwargs = _get_kwargs(
        enabled_only=enabled_only,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    *,
    client: AuthenticatedClient,
    enabled_only: bool | Unset = False,
) -> AdminListWebhooksResponse200 | RpcStatus | None:
    """List webhooks

    Args:
        enabled_only (bool | Unset):  Default: False.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminListWebhooksResponse200 | RpcStatus
    """

    return (
        await asyncio_detailed(
            client=client,
            enabled_only=enabled_only,
        )
    ).parsed
