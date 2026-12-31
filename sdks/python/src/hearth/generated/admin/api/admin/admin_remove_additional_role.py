from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.rpc_status import RpcStatus
from typing import cast


def _get_kwargs(
    id: str,
    user_id: str,
    role_name: str,
) -> dict[str, Any]:

    _kwargs: dict[str, Any] = {
        "method": "delete",
        "url": "/admin/organizations/{id}/members/{user_id}/roles/{role_name}".format(
            id=quote(str(id), safe=""),
            user_id=quote(str(user_id), safe=""),
            role_name=quote(str(role_name), safe=""),
        ),
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Any | RpcStatus | None:
    if response.status_code == 204:
        response_204 = cast(Any, None)
        return response_204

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
    user_id: str,
    role_name: str,
    *,
    client: AuthenticatedClient,
) -> Response[Any | RpcStatus]:
    """Remove a member's extra org role

     Checked against the admin privilege ceiling.

    Args:
        id (str):
        user_id (str):
        role_name (str):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | RpcStatus]
    """

    kwargs = _get_kwargs(
        id=id,
        user_id=user_id,
        role_name=role_name,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: str,
    user_id: str,
    role_name: str,
    *,
    client: AuthenticatedClient,
) -> Any | RpcStatus | None:
    """Remove a member's extra org role

     Checked against the admin privilege ceiling.

    Args:
        id (str):
        user_id (str):
        role_name (str):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | RpcStatus
    """

    return sync_detailed(
        id=id,
        user_id=user_id,
        role_name=role_name,
        client=client,
    ).parsed


async def asyncio_detailed(
    id: str,
    user_id: str,
    role_name: str,
    *,
    client: AuthenticatedClient,
) -> Response[Any | RpcStatus]:
    """Remove a member's extra org role

     Checked against the admin privilege ceiling.

    Args:
        id (str):
        user_id (str):
        role_name (str):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | RpcStatus]
    """

    kwargs = _get_kwargs(
        id=id,
        user_id=user_id,
        role_name=role_name,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: str,
    user_id: str,
    role_name: str,
    *,
    client: AuthenticatedClient,
) -> Any | RpcStatus | None:
    """Remove a member's extra org role

     Checked against the admin privilege ceiling.

    Args:
        id (str):
        user_id (str):
        role_name (str):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | RpcStatus
    """

    return (
        await asyncio_detailed(
            id=id,
            user_id=user_id,
            role_name=role_name,
            client=client,
        )
    ).parsed
