from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_move_realm_users_body import AdminMoveRealmUsersBody
from ...models.admin_move_realm_users_response_200 import AdminMoveRealmUsersResponse200
from ...models.rpc_status import RpcStatus
from typing import cast


def _get_kwargs(
    id: str,
    *,
    body: AdminMoveRealmUsersBody,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/realms/{id}/move-users".format(
            id=quote(str(id), safe=""),
        ),
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> AdminMoveRealmUsersResponse200 | RpcStatus | None:
    if response.status_code == 200:
        response_200 = AdminMoveRealmUsersResponse200.from_dict(response.json())

        return response_200

    if response.status_code == 401:
        response_401 = RpcStatus.from_dict(response.json())

        return response_401

    if response.status_code == 403:
        response_403 = RpcStatus.from_dict(response.json())

        return response_403

    if response.status_code == 404:
        response_404 = RpcStatus.from_dict(response.json())

        return response_404

    if response.status_code == 409:
        response_409 = RpcStatus.from_dict(response.json())

        return response_409

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[AdminMoveRealmUsersResponse200 | RpcStatus]:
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
    body: AdminMoveRealmUsersBody,
) -> Response[AdminMoveRealmUsersResponse200 | RpcStatus]:
    """Move or copy users of a realm to another realm

     One round of at most 100 users; send `next` of the answer as `after` until it is null. A move needs
    a source realm that is suspended or archived, and deletes each user there once the account and its
    access are in the destination realm. Caller must be a system-realm admin (`hearth.realm.admin` or
    `hearth.admin`, with `X-Realm-ID` set to the system realm). A cluster refuses it.

    Args:
        id (str):
        body (AdminMoveRealmUsersBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminMoveRealmUsersResponse200 | RpcStatus]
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
    body: AdminMoveRealmUsersBody,
) -> AdminMoveRealmUsersResponse200 | RpcStatus | None:
    """Move or copy users of a realm to another realm

     One round of at most 100 users; send `next` of the answer as `after` until it is null. A move needs
    a source realm that is suspended or archived, and deletes each user there once the account and its
    access are in the destination realm. Caller must be a system-realm admin (`hearth.realm.admin` or
    `hearth.admin`, with `X-Realm-ID` set to the system realm). A cluster refuses it.

    Args:
        id (str):
        body (AdminMoveRealmUsersBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminMoveRealmUsersResponse200 | RpcStatus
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
    body: AdminMoveRealmUsersBody,
) -> Response[AdminMoveRealmUsersResponse200 | RpcStatus]:
    """Move or copy users of a realm to another realm

     One round of at most 100 users; send `next` of the answer as `after` until it is null. A move needs
    a source realm that is suspended or archived, and deletes each user there once the account and its
    access are in the destination realm. Caller must be a system-realm admin (`hearth.realm.admin` or
    `hearth.admin`, with `X-Realm-ID` set to the system realm). A cluster refuses it.

    Args:
        id (str):
        body (AdminMoveRealmUsersBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminMoveRealmUsersResponse200 | RpcStatus]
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
    body: AdminMoveRealmUsersBody,
) -> AdminMoveRealmUsersResponse200 | RpcStatus | None:
    """Move or copy users of a realm to another realm

     One round of at most 100 users; send `next` of the answer as `after` until it is null. A move needs
    a source realm that is suspended or archived, and deletes each user there once the account and its
    access are in the destination realm. Caller must be a system-realm admin (`hearth.realm.admin` or
    `hearth.admin`, with `X-Realm-ID` set to the system realm). A cluster refuses it.

    Args:
        id (str):
        body (AdminMoveRealmUsersBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminMoveRealmUsersResponse200 | RpcStatus
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            body=body,
        )
    ).parsed
