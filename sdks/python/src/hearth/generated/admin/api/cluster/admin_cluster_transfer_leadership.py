from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_cluster_transfer_leadership_body import (
    AdminClusterTransferLeadershipBody,
)
from ...models.admin_cluster_transfer_leadership_response_200 import (
    AdminClusterTransferLeadershipResponse200,
)
from ...models.rpc_status import RpcStatus
from ...types import UNSET, Unset
from typing import cast


def _get_kwargs(
    *,
    body: AdminClusterTransferLeadershipBody | Unset = UNSET,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/cluster/transfer-leadership",
    }

    if not isinstance(body, Unset):
        _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> AdminClusterTransferLeadershipResponse200 | RpcStatus | None:
    if response.status_code == 200:
        response_200 = AdminClusterTransferLeadershipResponse200.from_dict(
            response.json()
        )

        return response_200

    if response.status_code == 400:
        response_400 = RpcStatus.from_dict(response.json())

        return response_400

    if response.status_code == 401:
        response_401 = RpcStatus.from_dict(response.json())

        return response_401

    if response.status_code == 403:
        response_403 = RpcStatus.from_dict(response.json())

        return response_403

    if response.status_code == 409:
        response_409 = RpcStatus.from_dict(response.json())

        return response_409

    if response.status_code == 422:
        response_422 = RpcStatus.from_dict(response.json())

        return response_422

    if response.status_code == 503:
        response_503 = RpcStatus.from_dict(response.json())

        return response_503

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[AdminClusterTransferLeadershipResponse200 | RpcStatus]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient,
    body: AdminClusterTransferLeadershipBody | Unset = UNSET,
) -> Response[AdminClusterTransferLeadershipResponse200 | RpcStatus]:
    """Step the Raft leader down

     Steps this node down so another voter wins the next election. This is not a targeted transfer: the
    pinned Raft library cannot choose the winner, so a body naming target_node_id is refused with 422,
    and a body with any other field is refused with 400.

    Args:
        body (AdminClusterTransferLeadershipBody | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminClusterTransferLeadershipResponse200 | RpcStatus]
    """

    kwargs = _get_kwargs(
        body=body,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    *,
    client: AuthenticatedClient,
    body: AdminClusterTransferLeadershipBody | Unset = UNSET,
) -> AdminClusterTransferLeadershipResponse200 | RpcStatus | None:
    """Step the Raft leader down

     Steps this node down so another voter wins the next election. This is not a targeted transfer: the
    pinned Raft library cannot choose the winner, so a body naming target_node_id is refused with 422,
    and a body with any other field is refused with 400.

    Args:
        body (AdminClusterTransferLeadershipBody | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminClusterTransferLeadershipResponse200 | RpcStatus
    """

    return sync_detailed(
        client=client,
        body=body,
    ).parsed


async def asyncio_detailed(
    *,
    client: AuthenticatedClient,
    body: AdminClusterTransferLeadershipBody | Unset = UNSET,
) -> Response[AdminClusterTransferLeadershipResponse200 | RpcStatus]:
    """Step the Raft leader down

     Steps this node down so another voter wins the next election. This is not a targeted transfer: the
    pinned Raft library cannot choose the winner, so a body naming target_node_id is refused with 422,
    and a body with any other field is refused with 400.

    Args:
        body (AdminClusterTransferLeadershipBody | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminClusterTransferLeadershipResponse200 | RpcStatus]
    """

    kwargs = _get_kwargs(
        body=body,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    *,
    client: AuthenticatedClient,
    body: AdminClusterTransferLeadershipBody | Unset = UNSET,
) -> AdminClusterTransferLeadershipResponse200 | RpcStatus | None:
    """Step the Raft leader down

     Steps this node down so another voter wins the next election. This is not a targeted transfer: the
    pinned Raft library cannot choose the winner, so a body naming target_node_id is refused with 422,
    and a body with any other field is refused with 400.

    Args:
        body (AdminClusterTransferLeadershipBody | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminClusterTransferLeadershipResponse200 | RpcStatus
    """

    return (
        await asyncio_detailed(
            client=client,
            body=body,
        )
    ).parsed
