from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_cluster_error import AdminClusterError
from ...models.admin_cluster_members import AdminClusterMembers
from ...models.admin_cluster_replace_member_request import (
    AdminClusterReplaceMemberRequest,
)
from ...models.rpc_status import RpcStatus
from typing import cast


def _get_kwargs(
    node_id: int,
    *,
    body: AdminClusterReplaceMemberRequest,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/cluster/members/{node_id}/replace".format(
            node_id=quote(str(node_id), safe=""),
        ),
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> AdminClusterError | AdminClusterMembers | RpcStatus | None:
    if response.status_code == 200:
        response_200 = AdminClusterMembers.from_dict(response.json())

        return response_200

    if response.status_code == 400:
        response_400 = AdminClusterError.from_dict(response.json())

        return response_400

    if response.status_code == 401:
        response_401 = RpcStatus.from_dict(response.json())

        return response_401

    if response.status_code == 403:
        response_403 = AdminClusterError.from_dict(response.json())

        return response_403

    if response.status_code == 409:
        response_409 = AdminClusterError.from_dict(response.json())

        return response_409

    if response.status_code == 413:
        response_413 = AdminClusterError.from_dict(response.json())

        return response_413

    if response.status_code == 503:
        response_503 = AdminClusterError.from_dict(response.json())

        return response_503

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[AdminClusterError | AdminClusterMembers | RpcStatus]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    node_id: int,
    *,
    client: AuthenticatedClient,
    body: AdminClusterReplaceMemberRequest,
) -> Response[AdminClusterError | AdminClusterMembers | RpcStatus]:
    """Replace a voter by a learner

     Replaces the voter `node_id` by the caught-up learner `new_node_id` in one joint change and retires
    `node_id`. Answers once the new voter set commits. Once `node_id` is retired and gone and
    `new_node_id` is a voter, answers the same.

    Args:
        node_id (int):
        body (AdminClusterReplaceMemberRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminClusterError | AdminClusterMembers | RpcStatus]
    """

    kwargs = _get_kwargs(
        node_id=node_id,
        body=body,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    node_id: int,
    *,
    client: AuthenticatedClient,
    body: AdminClusterReplaceMemberRequest,
) -> AdminClusterError | AdminClusterMembers | RpcStatus | None:
    """Replace a voter by a learner

     Replaces the voter `node_id` by the caught-up learner `new_node_id` in one joint change and retires
    `node_id`. Answers once the new voter set commits. Once `node_id` is retired and gone and
    `new_node_id` is a voter, answers the same.

    Args:
        node_id (int):
        body (AdminClusterReplaceMemberRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminClusterError | AdminClusterMembers | RpcStatus
    """

    return sync_detailed(
        node_id=node_id,
        client=client,
        body=body,
    ).parsed


async def asyncio_detailed(
    node_id: int,
    *,
    client: AuthenticatedClient,
    body: AdminClusterReplaceMemberRequest,
) -> Response[AdminClusterError | AdminClusterMembers | RpcStatus]:
    """Replace a voter by a learner

     Replaces the voter `node_id` by the caught-up learner `new_node_id` in one joint change and retires
    `node_id`. Answers once the new voter set commits. Once `node_id` is retired and gone and
    `new_node_id` is a voter, answers the same.

    Args:
        node_id (int):
        body (AdminClusterReplaceMemberRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminClusterError | AdminClusterMembers | RpcStatus]
    """

    kwargs = _get_kwargs(
        node_id=node_id,
        body=body,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    node_id: int,
    *,
    client: AuthenticatedClient,
    body: AdminClusterReplaceMemberRequest,
) -> AdminClusterError | AdminClusterMembers | RpcStatus | None:
    """Replace a voter by a learner

     Replaces the voter `node_id` by the caught-up learner `new_node_id` in one joint change and retires
    `node_id`. Answers once the new voter set commits. Once `node_id` is retired and gone and
    `new_node_id` is a voter, answers the same.

    Args:
        node_id (int):
        body (AdminClusterReplaceMemberRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminClusterError | AdminClusterMembers | RpcStatus
    """

    return (
        await asyncio_detailed(
            node_id=node_id,
            client=client,
            body=body,
        )
    ).parsed
