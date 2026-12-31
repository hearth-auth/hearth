from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_export_users_format import AdminExportUsersFormat
from ...models.admin_export_users_status import AdminExportUsersStatus
from ...types import UNSET, Unset


def _get_kwargs(
    *,
    format_: AdminExportUsersFormat | Unset = AdminExportUsersFormat.JSON,
    email: str | Unset = UNSET,
    username: str | Unset = UNSET,
    status: AdminExportUsersStatus | Unset = UNSET,
    attr: str | Unset = UNSET,
) -> dict[str, Any]:

    params: dict[str, Any] = {}

    json_format_: str | Unset = UNSET
    if not isinstance(format_, Unset):
        json_format_ = format_.value

    params["format"] = json_format_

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
        "url": "/admin/users/export",
        "params": params,
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Any | None:
    if response.status_code == 200:
        return None

    if response.status_code == 400:
        return None

    if response.status_code == 403:
        return None

    if response.status_code == 429:
        return None

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[Any]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient | Client,
    format_: AdminExportUsersFormat | Unset = AdminExportUsersFormat.JSON,
    email: str | Unset = UNSET,
    username: str | Unset = UNSET,
    status: AdminExportUsersStatus | Unset = UNSET,
    attr: str | Unset = UNSET,
) -> Response[Any]:
    """Export users

    Args:
        format_ (AdminExportUsersFormat | Unset):  Default: AdminExportUsersFormat.JSON.
        email (str | Unset):
        username (str | Unset):
        status (AdminExportUsersStatus | Unset):
        attr (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any]
    """

    kwargs = _get_kwargs(
        format_=format_,
        email=email,
        username=username,
        status=status,
        attr=attr,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


async def asyncio_detailed(
    *,
    client: AuthenticatedClient | Client,
    format_: AdminExportUsersFormat | Unset = AdminExportUsersFormat.JSON,
    email: str | Unset = UNSET,
    username: str | Unset = UNSET,
    status: AdminExportUsersStatus | Unset = UNSET,
    attr: str | Unset = UNSET,
) -> Response[Any]:
    """Export users

    Args:
        format_ (AdminExportUsersFormat | Unset):  Default: AdminExportUsersFormat.JSON.
        email (str | Unset):
        username (str | Unset):
        status (AdminExportUsersStatus | Unset):
        attr (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any]
    """

    kwargs = _get_kwargs(
        format_=format_,
        email=email,
        username=username,
        status=status,
        attr=attr,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)
