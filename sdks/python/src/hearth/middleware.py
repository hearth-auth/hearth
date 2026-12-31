"""Mode-aware ASGI and WSGI permission middleware for Hearth.

Both ``RequirePermissionMiddleware`` (ASGI) and ``WsgiPermissionMiddleware``
(WSGI) enforce an explicit ``mode`` parameter — they MUST NOT auto-detect the
mode from JWT claim presence.  Per spec §15.3: absence of a ``permissions``
claim in the token does NOT trigger a fallback to a network mode.

Usage (ASGI / Starlette / FastAPI)::

    from hearth import HearthClient
    from hearth.middleware import RequirePermissionMiddleware

    client = HearthClient(base_url, realm_id=realm_id)
    app = RequirePermissionMiddleware(
        app,
        client=client,
        permission="docs.write",
        mode="embedded",          # "embedded" | "introspection" | "decision"
    )

Usage (WSGI / Flask / Django)::

    from hearth.middleware import WsgiPermissionMiddleware

    app.wsgi_app = WsgiPermissionMiddleware(
        app.wsgi_app,
        client=client,
        permission="docs.write",
        mode="decision",
    )

An accepted request carries the token's :class:`~hearth.claims.Claims`: ASGI in
``scope["state"]["hearth_claims"]`` (Starlette: ``request.state.hearth_claims``),
WSGI in ``environ["hearth.claims"]``.
"""

from __future__ import annotations

import asyncio
import contextvars
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from http import HTTPStatus
from typing import TYPE_CHECKING, get_args

import anyio
import anyio.to_thread
from anyio.lowlevel import RunVar

from .claims import _SENDER_BOUND, Claims, _refuse_sender_bound
from .errors import (
    AuthorizationModeMismatchError,
    ConfigurationError,
    JWKSFetchError,
    TokenAudienceError,
    TokenInvalidError,
)
from .types import AccessTokenAuthorizationMode

if TYPE_CHECKING:
    from .client import HearthClient

# ASGI/WSGI callable type aliases (not enforced at runtime, only for type checkers).
ASGIApp = Callable[..., Awaitable[None]]
WSGIApp = Callable[..., object]


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

#: Checks at one time in this process, for all event loops together. Not in the
#: threads that anyio shares: a slow Hearth would then also hold the threads that
#: the application's own ``def`` routes run in.
_MAX_CHECKS = 40
_checks = ThreadPoolExecutor(_MAX_CHECKS, thread_name_prefix="hearth-check")
_limiter: RunVar[anyio.CapacityLimiter] = RunVar("hearth_checks")


async def _in_thread(check: Callable[..., Claims], token: str | None) -> Claims:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:  # trio
        limiter = _limiter.get(None)
        if limiter is None:
            limiter = anyio.CapacityLimiter(_MAX_CHECKS)
            _limiter.set(limiter)
        return await anyio.to_thread.run_sync(
            check, token, abandon_on_cancel=True, limiter=limiter
        )
    # On asyncio, anyio frees the slot of a cancelled check while its thread still
    # runs. A pool keeps the slot until the thread ends.
    return await loop.run_in_executor(
        _checks, contextvars.copy_context().run, check, token
    )


#: ``WWW-Authenticate`` for a request without a bearer token (RFC 6750 §3).
_CHALLENGE = 'Bearer realm="hearth"'
#: ``WWW-Authenticate`` for a token that does not verify or is not active.
_INVALID_TOKEN_CHALLENGE = 'Bearer realm="hearth", error="invalid_token"'


class _Refused(Exception):
    """The request is refused: the HTTP answer every adapter gives."""

    def __init__(self, status: int, body: str, challenge: str | None = None) -> None:
        super().__init__(body)
        self.status = status
        self.body = body
        self.challenge = challenge


def _extract_bearer_asgi(scope: dict) -> str | None:
    """Return the Bearer token from an ASGI HTTP scope, or None."""
    for name, value in scope.get("headers", []):
        if name.lower() == b"authorization":
            auth = value.decode("latin-1")
            if auth[:7].lower() == "bearer ":
                return auth[7:]
    return None


def _extract_bearer_environ(environ: dict) -> str | None:
    """Return the Bearer token from a WSGI environ dict, or None."""
    auth = environ.get("HTTP_AUTHORIZATION", "")
    if auth[:7].lower() == "bearer ":
        return auth[7:]
    return None


def _named(permission: str) -> str:
    """Refuse an unset permission: ``_Guard`` reads ``None`` as "check no permission"."""
    if not permission:
        raise ConfigurationError("permission is empty", field="permission")
    return permission


class _Guard:
    """The token check behind the ASGI, WSGI, Django and FastAPI adapters.

    *mode* is never guessed from the claims a token carries.  ``embedded``
    verifies the token locally.  ``introspection`` and ``decision`` check the
    audience and leave the signature to Hearth: the claims count only after
    Hearth accepted that same token.
    """

    def __init__(
        self,
        client: HearthClient | None,
        permission: str | None,
        mode: str,
        client_id: str = "",
        client_secret: str = "",
        organization_id: str | None = None,
        resource: str | None = None,
        audience: str | None = None,
    ) -> None:
        if client is None:
            raise ConfigurationError("a HearthClient is required", field="client")
        modes = get_args(AccessTokenAuthorizationMode)
        if mode not in modes:
            raise ConfigurationError(
                f"unknown mode {mode!r}, expected one of {', '.join(modes)}",
                field="mode",
            )
        self._client = client
        self._permission = permission
        self._mode = mode
        self._client_id = client_id or client._client_id
        self._client_secret = client_secret or client._client_secret
        if mode == "introspection" and not (self._client_id and self._client_secret):
            raise ConfigurationError(
                "introspection mode needs a client_id and a client_secret",
                field="client_secret",
            )
        self._organization_id = organization_id
        self._resource = resource
        self._audience = audience or client._audience

    @property
    def can_check(self) -> bool:
        """False in decision mode without a permission: there is nothing to ask."""
        return self._mode != "decision" or self._permission is not None

    def check(self, token: str | None) -> Claims:
        """Return the claims of an accepted token; blocks on the network.

        :raises _Refused: when the token is missing, bad or lacks the
            permission, or when the check itself fails (fail closed).
        :raises ConfigurationError: in decision mode without a permission.
        """
        if not self.can_check:
            raise ConfigurationError(
                "decision mode needs a permission to ask for", field="permission"
            )
        if not token:
            raise _Refused(401, "Unauthorized", _CHALLENGE)
        claims = self._authenticate(token)
        try:
            allowed, claims = self._authorize(token, claims)
        except _Refused:
            raise
        except Exception as exc:  # any error is a deny
            raise _Refused(403, "Forbidden") from exc
        if not allowed:
            raise _Refused(403, "Forbidden")
        return claims

    def _authenticate(self, token: str) -> Claims:
        try:
            claims = Claims.decode(token)
            if claims.token_type() == "required_action":
                # Spec §6 rule 6: never accepted for general API access.
                raise _Refused(
                    401,
                    "Required actions pending",
                    'Bearer realm="hearth", error="required_action"',
                )
            if self._mode == "embedded":
                return self._client.verify_token(token, audience=self._audience)
            if self._audience not in claims.audiences():
                raise TokenAudienceError(self._audience, claims.audiences())
            _refuse_sender_bound(claims)
            return claims
        except _Refused:
            raise
        except JWKSFetchError as exc:
            # The token was never checked, so do not call it invalid.
            raise _Refused(503, "Service Unavailable") from exc
        except Exception as exc:  # any failure to verify is an invalid token
            challenge = _INVALID_TOKEN_CHALLENGE
            if isinstance(exc, TokenInvalidError) and exc.reason == _SENDER_BOUND:
                challenge += f', error_description="{_SENDER_BOUND}"'
            raise _Refused(401, "Unauthorized", challenge) from exc

    def _authorize(self, token: str, claims: Claims) -> tuple[bool, Claims]:
        if self._mode == "decision":
            answer = self._client.check_permission(
                token,
                self._permission,
                organization_id=self._organization_id,
                resource=self._resource,
            )
            return answer.allowed, claims

        if (
            self._organization_id is not None
            and claims.organization_id() != self._organization_id
        ) or (self._resource is not None and self._resource not in claims.audiences()):
            return False, claims

        if self._mode == "introspection":
            live = self._client.introspect(
                token, client_id=self._client_id, client_secret=self._client_secret
            )
            if not live.active:
                raise _Refused(401, "Unauthorized", _INVALID_TOKEN_CHALLENGE)
            if live.mode != self._mode:
                raise AuthorizationModeMismatchError(self._mode, live.mode or "")
            claims = Claims(
                {
                    **claims._payload,
                    "permissions": live.permissions or [],
                    "roles": live.roles or [],
                    "groups": live.groups or [],
                    "org_groups": [],  # the answer has none
                }
            )

        return (
            self._permission is None or claims.hasPermission(self._permission)
        ), claims


# ---------------------------------------------------------------------------
# ASGI middleware
# ---------------------------------------------------------------------------


class RequirePermissionMiddleware:
    """ASGI middleware that enforces a Hearth permission check on every HTTP request.

    Non-HTTP connections (WebSocket, lifespan) pass through without checks: a
    browser cannot send an ``Authorization`` header with a WebSocket. Call
    ``client.verify_token`` in the WebSocket handler.

    :param app: The downstream ASGI application.
    :param client: An authenticated :class:`~hearth.client.HearthClient`.
    :param permission: Permission string to require, e.g. ``"docs.write"``.
    :param mode: Authorization mode.  Must be one of ``"embedded"``,
        ``"introspection"``, or ``"decision"``.  NEVER auto-detected.
    :param client_id: For ``mode="introspection"``.  Defaults to the client's own.
    :param client_secret: Required for ``mode="introspection"``.  Defaults to the
        client's own.
    :param organization_id: Accept only tokens issued in this organization.
    :param resource: Accept only tokens whose ``aud`` names this RFC 8707 resource.
    :raises ConfigurationError: when *mode* is unknown, or is ``introspection``
        without a client ID and secret.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        client: HearthClient,
        permission: str,
        mode: str,
        client_id: str = "",
        client_secret: str = "",
        organization_id: str | None = None,
        resource: str | None = None,
    ) -> None:
        self._app = app
        self._guard = _Guard(
            client,
            _named(permission),
            mode,
            client_id=client_id,
            client_secret=client_secret,
            organization_id=organization_id,
            resource=resource,
        )

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        try:
            # The check can fetch keys or ask Hearth: keep it off the event loop.
            claims = await _in_thread(self._guard.check, _extract_bearer_asgi(scope))
        except _Refused as refusal:
            headers = [(b"content-type", b"text/plain; charset=utf-8")]
            if refusal.challenge:
                headers.append((b"www-authenticate", refusal.challenge.encode()))
            await send(
                {
                    "type": "http.response.start",
                    "status": refusal.status,
                    "headers": headers,
                }
            )
            await send({"type": "http.response.body", "body": refusal.body.encode()})
            return

        scope.setdefault("state", {})["hearth_claims"] = claims
        await self._app(scope, receive, send)


# ---------------------------------------------------------------------------
# WSGI middleware
# ---------------------------------------------------------------------------


class WsgiPermissionMiddleware:
    """WSGI middleware that enforces a Hearth permission check on every request.

    :param app: The downstream WSGI application.
    :param client: An authenticated :class:`~hearth.client.HearthClient`.
    :param permission: Permission string to require, e.g. ``"docs.write"``.
    :param mode: Authorization mode.  Must be one of ``"embedded"``,
        ``"introspection"``, or ``"decision"``.  NEVER auto-detected.
    :param client_id: For ``mode="introspection"``.  Defaults to the client's own.
    :param client_secret: Required for ``mode="introspection"``.  Defaults to the
        client's own.
    :param organization_id: Accept only tokens issued in this organization.
    :param resource: Accept only tokens whose ``aud`` names this RFC 8707 resource.
    :raises ConfigurationError: when *mode* is unknown, or is ``introspection``
        without a client ID and secret.
    """

    def __init__(
        self,
        app: WSGIApp,
        *,
        client: HearthClient,
        permission: str,
        mode: str,
        client_id: str = "",
        client_secret: str = "",
        organization_id: str | None = None,
        resource: str | None = None,
    ) -> None:
        self._app = app
        self._guard = _Guard(
            client,
            _named(permission),
            mode,
            client_id=client_id,
            client_secret=client_secret,
            organization_id=organization_id,
            resource=resource,
        )

    def __call__(self, environ: dict, start_response: Callable) -> object:
        try:
            claims = self._guard.check(_extract_bearer_environ(environ))
        except _Refused as refusal:
            headers = [("Content-Type", "text/plain")]
            if refusal.challenge:
                headers.append(("WWW-Authenticate", refusal.challenge))
            phrase = HTTPStatus(refusal.status).phrase
            start_response(f"{refusal.status} {phrase}", headers)
            return [refusal.body.encode()]

        environ["hearth.claims"] = claims
        return self._app(environ, start_response)
