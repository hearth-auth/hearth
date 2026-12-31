from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_replace_saml_key_response_200 import AdminReplaceSamlKeyResponse200
from ...models.admin_replace_saml_key_step import AdminReplaceSamlKeyStep
from ...models.rpc_status import RpcStatus
from typing import cast


def _get_kwargs(
    id: str,
    *,
    step: AdminReplaceSamlKeyStep,
) -> dict[str, Any]:

    params: dict[str, Any] = {}

    json_step = step.value
    params["step"] = json_step

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/realms/{id}/replace-saml-key".format(
            id=quote(str(id), safe=""),
        ),
        "params": params,
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> AdminReplaceSamlKeyResponse200 | RpcStatus | None:
    if response.status_code == 200:
        response_200 = AdminReplaceSamlKeyResponse200.from_dict(response.json())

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

    if response.status_code == 409:
        response_409 = RpcStatus.from_dict(response.json())

        return response_409

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[AdminReplaceSamlKeyResponse200 | RpcStatus]:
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
    step: AdminReplaceSamlKeyStep,
) -> Response[AdminReplaceSamlKeyResponse200 | RpcStatus]:
    """Replace the realm's SAML signing key

     `publish` makes a new key and publishes its certificate in the SP metadata next to the old one,
    which goes on signing. `switch` signs with the new key and removes the old one. `now` does both at
    once, for a stolen key. The private key is never returned. Caller must be a system-realm admin, with
    `X-Realm-ID` set to the system realm.

    Args:
        id (str):
        step (AdminReplaceSamlKeyStep):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminReplaceSamlKeyResponse200 | RpcStatus]
    """

    kwargs = _get_kwargs(
        id=id,
        step=step,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: str,
    *,
    client: AuthenticatedClient,
    step: AdminReplaceSamlKeyStep,
) -> AdminReplaceSamlKeyResponse200 | RpcStatus | None:
    """Replace the realm's SAML signing key

     `publish` makes a new key and publishes its certificate in the SP metadata next to the old one,
    which goes on signing. `switch` signs with the new key and removes the old one. `now` does both at
    once, for a stolen key. The private key is never returned. Caller must be a system-realm admin, with
    `X-Realm-ID` set to the system realm.

    Args:
        id (str):
        step (AdminReplaceSamlKeyStep):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminReplaceSamlKeyResponse200 | RpcStatus
    """

    return sync_detailed(
        id=id,
        client=client,
        step=step,
    ).parsed


async def asyncio_detailed(
    id: str,
    *,
    client: AuthenticatedClient,
    step: AdminReplaceSamlKeyStep,
) -> Response[AdminReplaceSamlKeyResponse200 | RpcStatus]:
    """Replace the realm's SAML signing key

     `publish` makes a new key and publishes its certificate in the SP metadata next to the old one,
    which goes on signing. `switch` signs with the new key and removes the old one. `now` does both at
    once, for a stolen key. The private key is never returned. Caller must be a system-realm admin, with
    `X-Realm-ID` set to the system realm.

    Args:
        id (str):
        step (AdminReplaceSamlKeyStep):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminReplaceSamlKeyResponse200 | RpcStatus]
    """

    kwargs = _get_kwargs(
        id=id,
        step=step,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: str,
    *,
    client: AuthenticatedClient,
    step: AdminReplaceSamlKeyStep,
) -> AdminReplaceSamlKeyResponse200 | RpcStatus | None:
    """Replace the realm's SAML signing key

     `publish` makes a new key and publishes its certificate in the SP metadata next to the old one,
    which goes on signing. `switch` signs with the new key and removes the old one. `now` does both at
    once, for a stolen key. The private key is never returned. Caller must be a system-realm admin, with
    `X-Realm-ID` set to the system realm.

    Args:
        id (str):
        step (AdminReplaceSamlKeyStep):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminReplaceSamlKeyResponse200 | RpcStatus
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            step=step,
        )
    ).parsed
