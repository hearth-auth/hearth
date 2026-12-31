from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.rpc_status import RpcStatus
from ...types import File, FileTypes
from ...types import UNSET, Unset
from io import BytesIO
from typing import cast


def _get_kwargs(
    *,
    realm: str | Unset = UNSET,
    include_audit: bool | Unset = False,
) -> dict[str, Any]:

    params: dict[str, Any] = {}

    params["realm"] = realm

    params["include_audit"] = include_audit

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/backup",
        "params": params,
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> File | RpcStatus | None:
    if response.status_code == 200:
        response_200 = File(payload=BytesIO(response.content))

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

    if response.status_code == 429:
        response_429 = RpcStatus.from_dict(response.json())

        return response_429

    if response.status_code == 503:
        response_503 = RpcStatus.from_dict(response.json())

        return response_503

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[File | RpcStatus]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient,
    realm: str | Unset = UNSET,
    include_audit: bool | Unset = False,
) -> Response[File | RpcStatus]:
    """Create a backup

     An administrator of a realm gets that realm. An administrator of the system realm gets the realm
    that `realm` names, or every realm without it. So does the bearer of a backup token (`hearth backup
    token`), which needs no `X-Realm-ID` header.

    Args:
        realm (str | Unset):
        include_audit (bool | Unset):  Default: False.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[File | RpcStatus]
    """

    kwargs = _get_kwargs(
        realm=realm,
        include_audit=include_audit,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    *,
    client: AuthenticatedClient,
    realm: str | Unset = UNSET,
    include_audit: bool | Unset = False,
) -> File | RpcStatus | None:
    """Create a backup

     An administrator of a realm gets that realm. An administrator of the system realm gets the realm
    that `realm` names, or every realm without it. So does the bearer of a backup token (`hearth backup
    token`), which needs no `X-Realm-ID` header.

    Args:
        realm (str | Unset):
        include_audit (bool | Unset):  Default: False.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        File | RpcStatus
    """

    return sync_detailed(
        client=client,
        realm=realm,
        include_audit=include_audit,
    ).parsed


async def asyncio_detailed(
    *,
    client: AuthenticatedClient,
    realm: str | Unset = UNSET,
    include_audit: bool | Unset = False,
) -> Response[File | RpcStatus]:
    """Create a backup

     An administrator of a realm gets that realm. An administrator of the system realm gets the realm
    that `realm` names, or every realm without it. So does the bearer of a backup token (`hearth backup
    token`), which needs no `X-Realm-ID` header.

    Args:
        realm (str | Unset):
        include_audit (bool | Unset):  Default: False.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[File | RpcStatus]
    """

    kwargs = _get_kwargs(
        realm=realm,
        include_audit=include_audit,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    *,
    client: AuthenticatedClient,
    realm: str | Unset = UNSET,
    include_audit: bool | Unset = False,
) -> File | RpcStatus | None:
    """Create a backup

     An administrator of a realm gets that realm. An administrator of the system realm gets the realm
    that `realm` names, or every realm without it. So does the bearer of a backup token (`hearth backup
    token`), which needs no `X-Realm-ID` header.

    Args:
        realm (str | Unset):
        include_audit (bool | Unset):  Default: False.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        File | RpcStatus
    """

    return (
        await asyncio_detailed(
            client=client,
            realm=realm,
            include_audit=include_audit,
        )
    ).parsed
