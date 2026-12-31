from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.identity_admin_service_list_users_status import (
    IdentityAdminServiceListUsersStatus,
)
from ...models.rpc_status import RpcStatus
from ...models.v1_user_page import V1UserPage
from ...types import UNSET, Unset
from typing import cast


def _get_kwargs(
    *,
    cursor: str | Unset = UNSET,
    limit: int | Unset = 20,
    search: str | Unset = UNSET,
    email: str | Unset = UNSET,
    username: str | Unset = UNSET,
    status: IdentityAdminServiceListUsersStatus | Unset = UNSET,
    attr: str | Unset = UNSET,
) -> dict[str, Any]:

    params: dict[str, Any] = {}

    params["cursor"] = cursor

    params["limit"] = limit

    params["search"] = search

    params["email"] = email

    params["username"] = username

    json_status: str | Unset = UNSET
    if not isinstance(status, Unset):
        json_status = status.value

    params["status"] = json_status

    params["attr"] = attr

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "get",
        "url": "/admin/users",
        "params": params,
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> RpcStatus | V1UserPage:
    if response.status_code == 200:
        response_200 = V1UserPage.from_dict(response.json())

        return response_200

    if response.status_code == 400:
        response_400 = RpcStatus.from_dict(response.json())

        return response_400

    if response.status_code == 401:
        response_401 = RpcStatus.from_dict(response.json())

        return response_401

    response_default = RpcStatus.from_dict(response.json())

    return response_default


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[RpcStatus | V1UserPage]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient,
    cursor: str | Unset = UNSET,
    limit: int | Unset = 20,
    search: str | Unset = UNSET,
    email: str | Unset = UNSET,
    username: str | Unset = UNSET,
    status: IdentityAdminServiceListUsersStatus | Unset = UNSET,
    attr: str | Unset = UNSET,
) -> Response[RpcStatus | V1UserPage]:
    """List or search the users of the realm

     The filters go together. A query parameter that is not known is ignored.

    Args:
        cursor (str | Unset):
        limit (int | Unset):  Default: 20.
        search (str | Unset):
        email (str | Unset):
        username (str | Unset):
        status (IdentityAdminServiceListUsersStatus | Unset):
        attr (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[RpcStatus | V1UserPage]
    """

    kwargs = _get_kwargs(
        cursor=cursor,
        limit=limit,
        search=search,
        email=email,
        username=username,
        status=status,
        attr=attr,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    *,
    client: AuthenticatedClient,
    cursor: str | Unset = UNSET,
    limit: int | Unset = 20,
    search: str | Unset = UNSET,
    email: str | Unset = UNSET,
    username: str | Unset = UNSET,
    status: IdentityAdminServiceListUsersStatus | Unset = UNSET,
    attr: str | Unset = UNSET,
) -> RpcStatus | V1UserPage | None:
    """List or search the users of the realm

     The filters go together. A query parameter that is not known is ignored.

    Args:
        cursor (str | Unset):
        limit (int | Unset):  Default: 20.
        search (str | Unset):
        email (str | Unset):
        username (str | Unset):
        status (IdentityAdminServiceListUsersStatus | Unset):
        attr (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        RpcStatus | V1UserPage
    """

    return sync_detailed(
        client=client,
        cursor=cursor,
        limit=limit,
        search=search,
        email=email,
        username=username,
        status=status,
        attr=attr,
    ).parsed


async def asyncio_detailed(
    *,
    client: AuthenticatedClient,
    cursor: str | Unset = UNSET,
    limit: int | Unset = 20,
    search: str | Unset = UNSET,
    email: str | Unset = UNSET,
    username: str | Unset = UNSET,
    status: IdentityAdminServiceListUsersStatus | Unset = UNSET,
    attr: str | Unset = UNSET,
) -> Response[RpcStatus | V1UserPage]:
    """List or search the users of the realm

     The filters go together. A query parameter that is not known is ignored.

    Args:
        cursor (str | Unset):
        limit (int | Unset):  Default: 20.
        search (str | Unset):
        email (str | Unset):
        username (str | Unset):
        status (IdentityAdminServiceListUsersStatus | Unset):
        attr (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[RpcStatus | V1UserPage]
    """

    kwargs = _get_kwargs(
        cursor=cursor,
        limit=limit,
        search=search,
        email=email,
        username=username,
        status=status,
        attr=attr,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    *,
    client: AuthenticatedClient,
    cursor: str | Unset = UNSET,
    limit: int | Unset = 20,
    search: str | Unset = UNSET,
    email: str | Unset = UNSET,
    username: str | Unset = UNSET,
    status: IdentityAdminServiceListUsersStatus | Unset = UNSET,
    attr: str | Unset = UNSET,
) -> RpcStatus | V1UserPage | None:
    """List or search the users of the realm

     The filters go together. A query parameter that is not known is ignored.

    Args:
        cursor (str | Unset):
        limit (int | Unset):  Default: 20.
        search (str | Unset):
        email (str | Unset):
        username (str | Unset):
        status (IdentityAdminServiceListUsersStatus | Unset):
        attr (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        RpcStatus | V1UserPage
    """

    return (
        await asyncio_detailed(
            client=client,
            cursor=cursor,
            limit=limit,
            search=search,
            email=email,
            username=username,
            status=status,
            attr=attr,
        )
    ).parsed
