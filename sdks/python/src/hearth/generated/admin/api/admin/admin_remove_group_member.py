from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_remove_group_member_type import AdminRemoveGroupMemberType
from ...models.rpc_status import RpcStatus
from ...types import UNSET, Unset
from typing import cast


def _get_kwargs(
    id: str,
    member_id: str,
    *,
    type_: AdminRemoveGroupMemberType | Unset = AdminRemoveGroupMemberType.USER,
) -> dict[str, Any]:

    params: dict[str, Any] = {}

    json_type_: str | Unset = UNSET
    if not isinstance(type_, Unset):
        json_type_ = type_.value

    params["type"] = json_type_

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "delete",
        "url": "/admin/groups/{id}/members/{member_id}".format(
            id=quote(str(id), safe=""),
            member_id=quote(str(member_id), safe=""),
        ),
        "params": params,
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Any | RpcStatus | None:
    if response.status_code == 204:
        response_204 = cast(Any, None)
        return response_204

    if response.status_code == 400:
        response_400 = RpcStatus.from_dict(response.json())

        return response_400

    if response.status_code == 401:
        response_401 = RpcStatus.from_dict(response.json())

        return response_401

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[Any | RpcStatus]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    id: str,
    member_id: str,
    *,
    client: AuthenticatedClient,
    type_: AdminRemoveGroupMemberType | Unset = AdminRemoveGroupMemberType.USER,
) -> Response[Any | RpcStatus]:
    """Remove a member from a group

    Args:
        id (str):
        member_id (str):
        type_ (AdminRemoveGroupMemberType | Unset):  Default: AdminRemoveGroupMemberType.USER.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | RpcStatus]
    """

    kwargs = _get_kwargs(
        id=id,
        member_id=member_id,
        type_=type_,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: str,
    member_id: str,
    *,
    client: AuthenticatedClient,
    type_: AdminRemoveGroupMemberType | Unset = AdminRemoveGroupMemberType.USER,
) -> Any | RpcStatus | None:
    """Remove a member from a group

    Args:
        id (str):
        member_id (str):
        type_ (AdminRemoveGroupMemberType | Unset):  Default: AdminRemoveGroupMemberType.USER.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | RpcStatus
    """

    return sync_detailed(
        id=id,
        member_id=member_id,
        client=client,
        type_=type_,
    ).parsed


async def asyncio_detailed(
    id: str,
    member_id: str,
    *,
    client: AuthenticatedClient,
    type_: AdminRemoveGroupMemberType | Unset = AdminRemoveGroupMemberType.USER,
) -> Response[Any | RpcStatus]:
    """Remove a member from a group

    Args:
        id (str):
        member_id (str):
        type_ (AdminRemoveGroupMemberType | Unset):  Default: AdminRemoveGroupMemberType.USER.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | RpcStatus]
    """

    kwargs = _get_kwargs(
        id=id,
        member_id=member_id,
        type_=type_,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: str,
    member_id: str,
    *,
    client: AuthenticatedClient,
    type_: AdminRemoveGroupMemberType | Unset = AdminRemoveGroupMemberType.USER,
) -> Any | RpcStatus | None:
    """Remove a member from a group

    Args:
        id (str):
        member_id (str):
        type_ (AdminRemoveGroupMemberType | Unset):  Default: AdminRemoveGroupMemberType.USER.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | RpcStatus
    """

    return (
        await asyncio_detailed(
            id=id,
            member_id=member_id,
            client=client,
            type_=type_,
        )
    ).parsed
