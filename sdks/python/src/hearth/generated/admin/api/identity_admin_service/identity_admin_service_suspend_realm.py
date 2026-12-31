from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.rpc_status import RpcStatus
from ...models.v1_realm import V1Realm
from typing import cast


def _get_kwargs(
    id: str,
) -> dict[str, Any]:

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/realms/{id}/suspend".format(
            id=quote(str(id), safe=""),
        ),
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> RpcStatus | V1Realm | None:
    if response.status_code == 200:
        response_200 = V1Realm.from_dict(response.json())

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
) -> Response[RpcStatus | V1Realm]:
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
) -> Response[RpcStatus | V1Realm]:
    """Suspend a realm (incident-response freeze)

     Every token of the realm stops validating, its sessions are revoked and no new session starts until
    the realm is reinstated. Caller must be a system-realm admin (`hearth.realm.admin` or
    `hearth.admin`, with `X-Realm-ID` set to the system realm); the target realm's cross-realm trust
    policy applies. The system realm cannot be suspended. Audited in the target realm with the actor and
    old/new status. YAML reconciliation never clears a suspension.

    Args:
        id (str):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[RpcStatus | V1Realm]
    """

    kwargs = _get_kwargs(
        id=id,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: str,
    *,
    client: AuthenticatedClient,
) -> RpcStatus | V1Realm | None:
    """Suspend a realm (incident-response freeze)

     Every token of the realm stops validating, its sessions are revoked and no new session starts until
    the realm is reinstated. Caller must be a system-realm admin (`hearth.realm.admin` or
    `hearth.admin`, with `X-Realm-ID` set to the system realm); the target realm's cross-realm trust
    policy applies. The system realm cannot be suspended. Audited in the target realm with the actor and
    old/new status. YAML reconciliation never clears a suspension.

    Args:
        id (str):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        RpcStatus | V1Realm
    """

    return sync_detailed(
        id=id,
        client=client,
    ).parsed


async def asyncio_detailed(
    id: str,
    *,
    client: AuthenticatedClient,
) -> Response[RpcStatus | V1Realm]:
    """Suspend a realm (incident-response freeze)

     Every token of the realm stops validating, its sessions are revoked and no new session starts until
    the realm is reinstated. Caller must be a system-realm admin (`hearth.realm.admin` or
    `hearth.admin`, with `X-Realm-ID` set to the system realm); the target realm's cross-realm trust
    policy applies. The system realm cannot be suspended. Audited in the target realm with the actor and
    old/new status. YAML reconciliation never clears a suspension.

    Args:
        id (str):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[RpcStatus | V1Realm]
    """

    kwargs = _get_kwargs(
        id=id,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: str,
    *,
    client: AuthenticatedClient,
) -> RpcStatus | V1Realm | None:
    """Suspend a realm (incident-response freeze)

     Every token of the realm stops validating, its sessions are revoked and no new session starts until
    the realm is reinstated. Caller must be a system-realm admin (`hearth.realm.admin` or
    `hearth.admin`, with `X-Realm-ID` set to the system realm); the target realm's cross-realm trust
    policy applies. The system realm cannot be suspended. Audited in the target realm with the actor and
    old/new status. YAML reconciliation never clears a suspension.

    Args:
        id (str):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        RpcStatus | V1Realm
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
        )
    ).parsed
