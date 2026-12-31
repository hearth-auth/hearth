from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors

from ...models.admin_backup_restore_body import AdminBackupRestoreBody
from ...models.admin_backup_restore_mode import AdminBackupRestoreMode
from ...models.admin_restore_answer import AdminRestoreAnswer
from ...models.rpc_status import RpcStatus
from ...types import UNSET, Unset
from typing import cast


def _get_kwargs(
    *,
    body: AdminBackupRestoreBody,
    mode: AdminBackupRestoreMode | Unset = AdminBackupRestoreMode.SKIP,
    realm: str | Unset = UNSET,
    dry_run: bool | Unset = False,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    params: dict[str, Any] = {}

    json_mode: str | Unset = UNSET
    if not isinstance(mode, Unset):
        json_mode = mode.value

    params["mode"] = json_mode

    params["realm"] = realm

    params["dry_run"] = dry_run

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/admin/backup/restore",
        "params": params,
    }

    _kwargs["files"] = body.to_multipart()

    headers["Content-Type"] = "multipart/form-data; boundary=+++"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> AdminRestoreAnswer | RpcStatus | None:
    if response.status_code == 200:
        response_200 = AdminRestoreAnswer.from_dict(response.json())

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

    if response.status_code == 404:
        response_404 = RpcStatus.from_dict(response.json())

        return response_404

    if response.status_code == 409:
        response_409 = RpcStatus.from_dict(response.json())

        return response_409

    if response.status_code == 413:
        response_413 = RpcStatus.from_dict(response.json())

        return response_413

    if response.status_code == 429:
        response_429 = RpcStatus.from_dict(response.json())

        return response_429

    if response.status_code == 503:
        response_503 = RpcStatus.from_dict(response.json())

        return response_503

    if response.status_code == 507:
        response_507 = RpcStatus.from_dict(response.json())

        return response_507

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[AdminRestoreAnswer | RpcStatus]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient,
    body: AdminBackupRestoreBody,
    mode: AdminBackupRestoreMode | Unset = AdminBackupRestoreMode.SKIP,
    realm: str | Unset = UNSET,
    dry_run: bool | Unset = False,
) -> Response[AdminRestoreAnswer | RpcStatus]:
    """Restore from a backup

     The archive must carry a signature that `security.backup.verify_key` in hearth.yaml verifies; a
    server with `--dev` also takes one without it. An administrator of a realm restores only that realm.

    Args:
        mode (AdminBackupRestoreMode | Unset):  Default: AdminBackupRestoreMode.SKIP.
        realm (str | Unset):
        dry_run (bool | Unset):  Default: False.
        body (AdminBackupRestoreBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminRestoreAnswer | RpcStatus]
    """

    kwargs = _get_kwargs(
        body=body,
        mode=mode,
        realm=realm,
        dry_run=dry_run,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    *,
    client: AuthenticatedClient,
    body: AdminBackupRestoreBody,
    mode: AdminBackupRestoreMode | Unset = AdminBackupRestoreMode.SKIP,
    realm: str | Unset = UNSET,
    dry_run: bool | Unset = False,
) -> AdminRestoreAnswer | RpcStatus | None:
    """Restore from a backup

     The archive must carry a signature that `security.backup.verify_key` in hearth.yaml verifies; a
    server with `--dev` also takes one without it. An administrator of a realm restores only that realm.

    Args:
        mode (AdminBackupRestoreMode | Unset):  Default: AdminBackupRestoreMode.SKIP.
        realm (str | Unset):
        dry_run (bool | Unset):  Default: False.
        body (AdminBackupRestoreBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminRestoreAnswer | RpcStatus
    """

    return sync_detailed(
        client=client,
        body=body,
        mode=mode,
        realm=realm,
        dry_run=dry_run,
    ).parsed


async def asyncio_detailed(
    *,
    client: AuthenticatedClient,
    body: AdminBackupRestoreBody,
    mode: AdminBackupRestoreMode | Unset = AdminBackupRestoreMode.SKIP,
    realm: str | Unset = UNSET,
    dry_run: bool | Unset = False,
) -> Response[AdminRestoreAnswer | RpcStatus]:
    """Restore from a backup

     The archive must carry a signature that `security.backup.verify_key` in hearth.yaml verifies; a
    server with `--dev` also takes one without it. An administrator of a realm restores only that realm.

    Args:
        mode (AdminBackupRestoreMode | Unset):  Default: AdminBackupRestoreMode.SKIP.
        realm (str | Unset):
        dry_run (bool | Unset):  Default: False.
        body (AdminBackupRestoreBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[AdminRestoreAnswer | RpcStatus]
    """

    kwargs = _get_kwargs(
        body=body,
        mode=mode,
        realm=realm,
        dry_run=dry_run,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    *,
    client: AuthenticatedClient,
    body: AdminBackupRestoreBody,
    mode: AdminBackupRestoreMode | Unset = AdminBackupRestoreMode.SKIP,
    realm: str | Unset = UNSET,
    dry_run: bool | Unset = False,
) -> AdminRestoreAnswer | RpcStatus | None:
    """Restore from a backup

     The archive must carry a signature that `security.backup.verify_key` in hearth.yaml verifies; a
    server with `--dev` also takes one without it. An administrator of a realm restores only that realm.

    Args:
        mode (AdminBackupRestoreMode | Unset):  Default: AdminBackupRestoreMode.SKIP.
        realm (str | Unset):
        dry_run (bool | Unset):  Default: False.
        body (AdminBackupRestoreBody):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        AdminRestoreAnswer | RpcStatus
    """

    return (
        await asyncio_detailed(
            client=client,
            body=body,
            mode=mode,
            realm=realm,
            dry_run=dry_run,
        )
    ).parsed
