from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.rpc_status import RpcStatus
from ...types import UNSET, Unset
from typing import cast


def _get_kwargs(
    id: str,
    permission: str,
    *,
    org_id: str | Unset = UNSET,
) -> dict[str, Any]:

    params: dict[str, Any] = {}

    params["org_id"] = org_id

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "delete",
        "url": "/admin/users/{id}/permissions/{permission}".format(
            id=quote(str(id), safe=""),
            permission=quote(str(permission), safe=""),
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

    if response.status_code == 401:
        response_401 = RpcStatus.from_dict(response.json())

        return response_401

    if response.status_code == 403:
        response_403 = RpcStatus.from_dict(response.json())

        return response_403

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
    permission: str,
    *,
    client: AuthenticatedClient,
    org_id: str | Unset = UNSET,
) -> Response[Any | RpcStatus]:
    """Revoke a direct permission grant

     Add `?org_id=` for an org-scoped grant. Checked against the admin privilege ceiling.

    Args:
        id (str):
        permission (str):
        org_id (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | RpcStatus]
    """

    kwargs = _get_kwargs(
        id=id,
        permission=permission,
        org_id=org_id,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: str,
    permission: str,
    *,
    client: AuthenticatedClient,
    org_id: str | Unset = UNSET,
) -> Any | RpcStatus | None:
    """Revoke a direct permission grant

     Add `?org_id=` for an org-scoped grant. Checked against the admin privilege ceiling.

    Args:
        id (str):
        permission (str):
        org_id (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | RpcStatus
    """

    return sync_detailed(
        id=id,
        permission=permission,
        client=client,
        org_id=org_id,
    ).parsed


async def asyncio_detailed(
    id: str,
    permission: str,
    *,
    client: AuthenticatedClient,
    org_id: str | Unset = UNSET,
) -> Response[Any | RpcStatus]:
    """Revoke a direct permission grant

     Add `?org_id=` for an org-scoped grant. Checked against the admin privilege ceiling.

    Args:
        id (str):
        permission (str):
        org_id (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | RpcStatus]
    """

    kwargs = _get_kwargs(
        id=id,
        permission=permission,
        org_id=org_id,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: str,
    permission: str,
    *,
    client: AuthenticatedClient,
    org_id: str | Unset = UNSET,
) -> Any | RpcStatus | None:
    """Revoke a direct permission grant

     Add `?org_id=` for an org-scoped grant. Checked against the admin privilege ceiling.

    Args:
        id (str):
        permission (str):
        org_id (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | RpcStatus
    """

    return (
        await asyncio_detailed(
            id=id,
            permission=permission,
            client=client,
            org_id=org_id,
        )
    ).parsed
