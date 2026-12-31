from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_import_users_answer import AdminImportUsersAnswer
from ...models.admin_import_users_request import AdminImportUsersRequest
from ...models.rpc_status import RpcStatus
from typing import cast


def _get_kwargs(
    *,
    body: AdminImportUsersRequest,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/users/import",
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> AdminImportUsersAnswer | RpcStatus | None:
    if response.status_code == 200:
        response_200 = AdminImportUsersAnswer.from_dict(response.json())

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
) -> Response[AdminImportUsersAnswer | RpcStatus]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient,
    body: AdminImportUsersRequest,
) -> Response[AdminImportUsersAnswer | RpcStatus]:
    """Import users (migration)

     Creates one user for each entry. An entry that fails gets an error in `results`, and the other
    entries continue. A request takes at most 10,000 entries and a body of at most 16 MiB; the import
    checks the admin token before it reads the body.

    Args:
        body (AdminImportUsersRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminImportUsersAnswer | RpcStatus]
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
    body: AdminImportUsersRequest,
) -> AdminImportUsersAnswer | RpcStatus | None:
    """Import users (migration)

     Creates one user for each entry. An entry that fails gets an error in `results`, and the other
    entries continue. A request takes at most 10,000 entries and a body of at most 16 MiB; the import
    checks the admin token before it reads the body.

    Args:
        body (AdminImportUsersRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminImportUsersAnswer | RpcStatus
    """

    return sync_detailed(
        client=client,
        body=body,
    ).parsed


async def asyncio_detailed(
    *,
    client: AuthenticatedClient,
    body: AdminImportUsersRequest,
) -> Response[AdminImportUsersAnswer | RpcStatus]:
    """Import users (migration)

     Creates one user for each entry. An entry that fails gets an error in `results`, and the other
    entries continue. A request takes at most 10,000 entries and a body of at most 16 MiB; the import
    checks the admin token before it reads the body.

    Args:
        body (AdminImportUsersRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminImportUsersAnswer | RpcStatus]
    """

    kwargs = _get_kwargs(
        body=body,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    *,
    client: AuthenticatedClient,
    body: AdminImportUsersRequest,
) -> AdminImportUsersAnswer | RpcStatus | None:
    """Import users (migration)

     Creates one user for each entry. An entry that fails gets an error in `results`, and the other
    entries continue. A request takes at most 10,000 entries and a body of at most 16 MiB; the import
    checks the admin token before it reads the body.

    Args:
        body (AdminImportUsersRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminImportUsersAnswer | RpcStatus
    """

    return (
        await asyncio_detailed(
            client=client,
            body=body,
        )
    ).parsed
