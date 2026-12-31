from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_cluster_add_member_request import AdminClusterAddMemberRequest
from ...models.admin_cluster_error import AdminClusterError
from ...models.admin_cluster_member import AdminClusterMember
from ...models.rpc_status import RpcStatus
from typing import cast


def _get_kwargs(
    *,
    body: AdminClusterAddMemberRequest,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/cluster/members",
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> AdminClusterError | AdminClusterMember | RpcStatus | None:
    if response.status_code == 202:
        response_202 = AdminClusterMember.from_dict(response.json())

        return response_202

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
) -> Response[AdminClusterError | AdminClusterMember | RpcStatus]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient,
    body: AdminClusterAddMemberRequest,
) -> Response[AdminClusterError | AdminClusterMember | RpcStatus]:
    """Add a learner

     Adds the node as a learner. Answers once the entry that adds it commits; the learner then catches
    up. Start the node with `cluster.join_existing: true` first. An add of a member at the same address
    answers the same.

    Args:
        body (AdminClusterAddMemberRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminClusterError | AdminClusterMember | RpcStatus]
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
    body: AdminClusterAddMemberRequest,
) -> AdminClusterError | AdminClusterMember | RpcStatus | None:
    """Add a learner

     Adds the node as a learner. Answers once the entry that adds it commits; the learner then catches
    up. Start the node with `cluster.join_existing: true` first. An add of a member at the same address
    answers the same.

    Args:
        body (AdminClusterAddMemberRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminClusterError | AdminClusterMember | RpcStatus
    """

    return sync_detailed(
        client=client,
        body=body,
    ).parsed


async def asyncio_detailed(
    *,
    client: AuthenticatedClient,
    body: AdminClusterAddMemberRequest,
) -> Response[AdminClusterError | AdminClusterMember | RpcStatus]:
    """Add a learner

     Adds the node as a learner. Answers once the entry that adds it commits; the learner then catches
    up. Start the node with `cluster.join_existing: true` first. An add of a member at the same address
    answers the same.

    Args:
        body (AdminClusterAddMemberRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminClusterError | AdminClusterMember | RpcStatus]
    """

    kwargs = _get_kwargs(
        body=body,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    *,
    client: AuthenticatedClient,
    body: AdminClusterAddMemberRequest,
) -> AdminClusterError | AdminClusterMember | RpcStatus | None:
    """Add a learner

     Adds the node as a learner. Answers once the entry that adds it commits; the learner then catches
    up. Start the node with `cluster.join_existing: true` first. An add of a member at the same address
    answers the same.

    Args:
        body (AdminClusterAddMemberRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminClusterError | AdminClusterMember | RpcStatus
    """

    return (
        await asyncio_detailed(
            client=client,
            body=body,
        )
    ).parsed
