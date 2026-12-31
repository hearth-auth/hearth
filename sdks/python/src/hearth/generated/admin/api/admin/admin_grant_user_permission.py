from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_grant_user_permission_body import AdminGrantUserPermissionBody
from ...models.admin_user_permission import AdminUserPermission
from ...models.rpc_status import RpcStatus
from typing import cast


def _get_kwargs(
    id: str,
    *,
    body: AdminGrantUserPermissionBody,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/users/{id}/permissions".format(
            id=quote(str(id), safe=""),
        ),
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> AdminUserPermission | RpcStatus | None:
    if response.status_code == 201:
        response_201 = AdminUserPermission.from_dict(response.json())

        return response_201

    if response.status_code == 400:
        response_400 = RpcStatus.from_dict(response.json())

        return response_400

    if response.status_code == 401:
        response_401 = RpcStatus.from_dict(response.json())

        return response_401

    if response.status_code == 403:
        response_403 = RpcStatus.from_dict(response.json())

        return response_403

    if response.status_code == 404:
        response_404 = RpcStatus.from_dict(response.json())

        return response_404

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[AdminUserPermission | RpcStatus]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    id: str,
    *,
    client: AuthenticatedClient,
    body: AdminGrantUserPermissionBody,
) -> Response[AdminUserPermission | RpcStatus]:
    """Grant a permission directly to a user

     A sub-admin may grant only a permission it holds; `granted_by` is the caller.

    Args:
        id (str):
        body (AdminGrantUserPermissionBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminUserPermission | RpcStatus]
    """

    kwargs = _get_kwargs(
        id=id,
        body=body,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: str,
    *,
    client: AuthenticatedClient,
    body: AdminGrantUserPermissionBody,
) -> AdminUserPermission | RpcStatus | None:
    """Grant a permission directly to a user

     A sub-admin may grant only a permission it holds; `granted_by` is the caller.

    Args:
        id (str):
        body (AdminGrantUserPermissionBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminUserPermission | RpcStatus
    """

    return sync_detailed(
        id=id,
        client=client,
        body=body,
    ).parsed


async def asyncio_detailed(
    id: str,
    *,
    client: AuthenticatedClient,
    body: AdminGrantUserPermissionBody,
) -> Response[AdminUserPermission | RpcStatus]:
    """Grant a permission directly to a user

     A sub-admin may grant only a permission it holds; `granted_by` is the caller.

    Args:
        id (str):
        body (AdminGrantUserPermissionBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminUserPermission | RpcStatus]
    """

    kwargs = _get_kwargs(
        id=id,
        body=body,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: str,
    *,
    client: AuthenticatedClient,
    body: AdminGrantUserPermissionBody,
) -> AdminUserPermission | RpcStatus | None:
    """Grant a permission directly to a user

     A sub-admin may grant only a permission it holds; `granted_by` is the caller.

    Args:
        id (str):
        body (AdminGrantUserPermissionBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminUserPermission | RpcStatus
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            body=body,
        )
    ).parsed
