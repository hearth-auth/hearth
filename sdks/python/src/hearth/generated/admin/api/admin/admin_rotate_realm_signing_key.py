from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_rotate_realm_signing_key_response_200 import (
    AdminRotateRealmSigningKeyResponse200,
)
from ...models.rpc_status import RpcStatus
from ...types import UNSET, Unset
from typing import cast


def _get_kwargs(
    id: str,
    *,
    grace_period_secs: int | Unset = 0,
) -> dict[str, Any]:

    params: dict[str, Any] = {}

    params["grace_period_secs"] = grace_period_secs

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/realms/{id}/rotate-signing-key".format(
            id=quote(str(id), safe=""),
        ),
        "params": params,
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> AdminRotateRealmSigningKeyResponse200 | RpcStatus | None:
    if response.status_code == 200:
        response_200 = AdminRotateRealmSigningKeyResponse200.from_dict(response.json())

        return response_200

    if response.status_code == 400:
        response_400 = RpcStatus.from_dict(response.json())

        return response_400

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
) -> Response[AdminRotateRealmSigningKeyResponse200 | RpcStatus]:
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
    grace_period_secs: int | Unset = 0,
) -> Response[AdminRotateRealmSigningKeyResponse200 | RpcStatus]:
    """Rotate the realm's Ed25519 signing key

     Publishes a new signing key and revokes every retired key for the realm. Tokens signed with the old
    key stop validating immediately, which is what makes this a usable remedy for a leaked key. A
    planned rotation may opt into a grace window with `grace_period_secs`; do not use it after a
    compromise, because the window protects whoever holds the leaked key too.

    Args:
        id (str):
        grace_period_secs (int | Unset):  Default: 0.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminRotateRealmSigningKeyResponse200 | RpcStatus]
    """

    kwargs = _get_kwargs(
        id=id,
        grace_period_secs=grace_period_secs,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: str,
    *,
    client: AuthenticatedClient,
    grace_period_secs: int | Unset = 0,
) -> AdminRotateRealmSigningKeyResponse200 | RpcStatus | None:
    """Rotate the realm's Ed25519 signing key

     Publishes a new signing key and revokes every retired key for the realm. Tokens signed with the old
    key stop validating immediately, which is what makes this a usable remedy for a leaked key. A
    planned rotation may opt into a grace window with `grace_period_secs`; do not use it after a
    compromise, because the window protects whoever holds the leaked key too.

    Args:
        id (str):
        grace_period_secs (int | Unset):  Default: 0.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminRotateRealmSigningKeyResponse200 | RpcStatus
    """

    return sync_detailed(
        id=id,
        client=client,
        grace_period_secs=grace_period_secs,
    ).parsed


async def asyncio_detailed(
    id: str,
    *,
    client: AuthenticatedClient,
    grace_period_secs: int | Unset = 0,
) -> Response[AdminRotateRealmSigningKeyResponse200 | RpcStatus]:
    """Rotate the realm's Ed25519 signing key

     Publishes a new signing key and revokes every retired key for the realm. Tokens signed with the old
    key stop validating immediately, which is what makes this a usable remedy for a leaked key. A
    planned rotation may opt into a grace window with `grace_period_secs`; do not use it after a
    compromise, because the window protects whoever holds the leaked key too.

    Args:
        id (str):
        grace_period_secs (int | Unset):  Default: 0.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminRotateRealmSigningKeyResponse200 | RpcStatus]
    """

    kwargs = _get_kwargs(
        id=id,
        grace_period_secs=grace_period_secs,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: str,
    *,
    client: AuthenticatedClient,
    grace_period_secs: int | Unset = 0,
) -> AdminRotateRealmSigningKeyResponse200 | RpcStatus | None:
    """Rotate the realm's Ed25519 signing key

     Publishes a new signing key and revokes every retired key for the realm. Tokens signed with the old
    key stop validating immediately, which is what makes this a usable remedy for a leaked key. A
    planned rotation may opt into a grace window with `grace_period_secs`; do not use it after a
    compromise, because the window protects whoever holds the leaked key too.

    Args:
        id (str):
        grace_period_secs (int | Unset):  Default: 0.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminRotateRealmSigningKeyResponse200 | RpcStatus
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            grace_period_secs=grace_period_secs,
        )
    ).parsed
