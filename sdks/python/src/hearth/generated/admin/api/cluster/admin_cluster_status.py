from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ...client import AuthenticatedClient, Client
from ...types import Response, UNSET
from ... import errors


def _get_kwargs() -> dict[str, Any]:

    _kwargs: dict[str, Any] = {
        "method": "get",
        "url": "/admin/cluster/status",
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Any | None:
    if response.status_code == 200:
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
) -> Response[Any]:
    """Raft cluster status

     This node's role, term, last applied index and peers. peers_drift is true when this node's
    cluster.peers names other voters than its Raft membership; update the file so a cold re-bootstrap
    uses the current voters. config_not_applied lists the realms and parts of hearth.yaml that could not
    be applied; it is empty when the file is applied. config_differs is null, or says what to do when
    this node's file is not the one that the cluster applied. settings_not_ready names the settings that
    do not fit the other nodes and keep this node not ready. settings_differ names the other settings
    that differ from the leader's file. No value is shown.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any]
    """

    kwargs = _get_kwargs()

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


async def asyncio_detailed(
    *,
    client: AuthenticatedClient | Client,
) -> Response[Any]:
    """Raft cluster status

     This node's role, term, last applied index and peers. peers_drift is true when this node's
    cluster.peers names other voters than its Raft membership; update the file so a cold re-bootstrap
    uses the current voters. config_not_applied lists the realms and parts of hearth.yaml that could not
    be applied; it is empty when the file is applied. config_differs is null, or says what to do when
    this node's file is not the one that the cluster applied. settings_not_ready names the settings that
    do not fit the other nodes and keep this node not ready. settings_differ names the other settings
    that differ from the leader's file. No value is shown.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any]
    """

    kwargs = _get_kwargs()

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)
