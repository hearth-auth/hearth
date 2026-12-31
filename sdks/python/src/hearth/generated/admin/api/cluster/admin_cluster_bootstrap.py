from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_cluster_bootstrap_response_200 import (
    AdminClusterBootstrapResponse200,
)
from ...models.rpc_status import RpcStatus
from typing import cast


def _get_kwargs() -> dict[str, Any]:

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/cluster/bootstrap",
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> AdminClusterBootstrapResponse200 | RpcStatus | None:
    if response.status_code == 200:
        response_200 = AdminClusterBootstrapResponse200.from_dict(response.json())

        return response_200

    if response.status_code == 401:
        response_401 = RpcStatus.from_dict(response.json())

        return response_401

    if response.status_code == 403:
        response_403 = RpcStatus.from_dict(response.json())

        return response_403

    if response.status_code == 409:
        response_409 = RpcStatus.from_dict(response.json())

        return response_409

    if response.status_code == 503:
        response_503 = RpcStatus.from_dict(response.json())

        return response_503

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[AdminClusterBootstrapResponse200 | RpcStatus]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient,
) -> Response[AdminClusterBootstrapResponse200 | RpcStatus]:
    """Bootstrap the Raft cluster

     Accepted only on the lowest node ID of cluster.peers, while the node is not initialised. Any other
    node, an initialised node and a node with cluster.join_existing answer 409. So does a node that
    holds data while a peer is not confirmed to hold the same data.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminClusterBootstrapResponse200 | RpcStatus]
    """

    kwargs = _get_kwargs()

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    *,
    client: AuthenticatedClient,
) -> AdminClusterBootstrapResponse200 | RpcStatus | None:
    """Bootstrap the Raft cluster

     Accepted only on the lowest node ID of cluster.peers, while the node is not initialised. Any other
    node, an initialised node and a node with cluster.join_existing answer 409. So does a node that
    holds data while a peer is not confirmed to hold the same data.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminClusterBootstrapResponse200 | RpcStatus
    """

    return sync_detailed(
        client=client,
    ).parsed


async def asyncio_detailed(
    *,
    client: AuthenticatedClient,
) -> Response[AdminClusterBootstrapResponse200 | RpcStatus]:
    """Bootstrap the Raft cluster

     Accepted only on the lowest node ID of cluster.peers, while the node is not initialised. Any other
    node, an initialised node and a node with cluster.join_existing answer 409. So does a node that
    holds data while a peer is not confirmed to hold the same data.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminClusterBootstrapResponse200 | RpcStatus]
    """

    kwargs = _get_kwargs()

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    *,
    client: AuthenticatedClient,
) -> AdminClusterBootstrapResponse200 | RpcStatus | None:
    """Bootstrap the Raft cluster

     Accepted only on the lowest node ID of cluster.peers, while the node is not initialised. Any other
    node, an initialised node and a node with cluster.join_existing answer 409. So does a node that
    holds data while a peer is not confirmed to hold the same data.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminClusterBootstrapResponse200 | RpcStatus
    """

    return (
        await asyncio_detailed(
            client=client,
        )
    ).parsed
