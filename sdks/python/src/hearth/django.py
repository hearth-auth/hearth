"""Django class-based middleware adapter for Hearth authentication.

Provides :class:`HearthDjangoMiddleware` for installation via Django's
``MIDDLEWARE`` settings list, and :func:`require_permission` as a per-view
decorator.

Usage (settings.py)::

    from hearth import HearthClient

    HEARTH_CLIENT = HearthClient("https://auth.example.com", realm_id="my-realm")
    HEARTH_MODE = "embedded"        # "embedded" | "introspection" | "decision"
    # Optional — enforce this permission on every request:
    HEARTH_PERMISSION = "app.access"

    MIDDLEWARE = [
        ...
        "hearth.django.HearthDjangoMiddleware",
    ]

Usage (views.py)::

    from hearth.django import require_permission

    @require_permission("docs.write")
    def my_view(request):
        user_id = request.hearth_claims.subject()
        return HttpResponse("ok")
"""

from __future__ import annotations

from collections.abc import Callable
from functools import lru_cache, wraps

from asgiref.sync import iscoroutinefunction, markcoroutinefunction, sync_to_async

try:
    from django.conf import settings as django_settings
    from django.http import HttpRequest, HttpResponse
except ImportError as _exc:  # pragma: no cover
    raise ImportError(
        "hearth.django requires Django. Install it with: pip install django"
    ) from _exc

from .client import HearthClient
from .middleware import _extract_bearer_environ, _Guard, _named, _Refused

#: One client, and so one key cache, per address and realm.
_client_for = lru_cache(HearthClient)


def _guard_from_settings(permission: str | None, **given) -> _Guard:
    """Build the check from *given*; what is ``None`` comes from the settings."""

    def setting(name: str, default=None):
        value = given.get(name.lower())
        if value is None:
            value = getattr(django_settings, f"HEARTH_{name}", None)
        return default if value is None else value

    client = setting("CLIENT")
    base_url, realm_id = setting("BASE_URL"), setting("REALM_ID")
    if client is None and base_url and realm_id:
        client = _client_for(base_url, realm_id)
    return _Guard(
        client,
        permission,
        setting("MODE", "embedded"),
        client_id=setting("CLIENT_ID", ""),
        client_secret=setting("CLIENT_SECRET", ""),
        organization_id=setting("ORGANIZATION_ID"),
        resource=setting("RESOURCE"),
    )


def _refusal_response(refusal: _Refused) -> HttpResponse:
    resp = HttpResponse(refusal.body, status=refusal.status, content_type="text/plain")
    if refusal.challenge:
        resp["WWW-Authenticate"] = refusal.challenge
    return resp


# ---------------------------------------------------------------------------
# HearthDjangoMiddleware
# ---------------------------------------------------------------------------


class HearthDjangoMiddleware:
    """Django new-style class middleware that checks the Bearer token.

    Sets ``request.hearth_token`` (the raw JWT) and ``request.hearth_claims``
    (its :class:`~hearth.claims.Claims`) once the token passed the check.  Both
    are ``None`` for a request without a token.  A token that is sent must be
    valid: a bad one receives 401, also when no permission is configured.

    In ``decision`` mode without ``HEARTH_PERMISSION`` there is nothing to ask
    Hearth, so both stay ``None`` and :func:`require_permission` does the check.

    **Required Django settings** (at least one of):

    * ``HEARTH_CLIENT`` — a pre-built :class:`~hearth.client.HearthClient`
      instance (preferred).
    * ``HEARTH_BASE_URL`` + ``HEARTH_REALM_ID`` — used to build a client
      automatically.

    **Optional Django settings**, shared with :func:`require_permission`:

    * ``HEARTH_MODE`` (str) — ``"embedded"`` (default), ``"introspection"``,
      or ``"decision"``.
    * ``HEARTH_PERMISSION`` (str) — when set, every request must carry a token
      with this permission. Without a token: 401; without the permission: 403.
    * ``HEARTH_CLIENT_ID``, ``HEARTH_CLIENT_SECRET`` (str) — required for
      ``introspection`` mode, unless the client carries them.
    * ``HEARTH_ORGANIZATION_ID`` (str) — accept only tokens issued in this
      organization.
    * ``HEARTH_RESOURCE`` (str) — accept only tokens whose ``aud`` names this
      RFC 8707 resource.

    :raises ConfigurationError: at startup, without a client, with an unknown mode,
        in ``introspection`` mode without a client ID and secret, or with an empty
        ``HEARTH_PERMISSION``.
    """

    def __init__(self, get_response: Callable) -> None:
        self.get_response = get_response
        self._permission: str | None = getattr(
            django_settings, "HEARTH_PERMISSION", None
        )
        if self._permission is not None:
            _named(self._permission)
        self._guard = _guard_from_settings(self._permission)

    def __call__(self, request: HttpRequest) -> HttpResponse:
        request.hearth_token = request.hearth_claims = None
        token = _extract_bearer_environ(request.META)
        if self._permission or (token and self._guard.can_check):
            try:
                request.hearth_claims = self._guard.check(token)
            except _Refused as refusal:
                return _refusal_response(refusal)
            request.hearth_token = token
        return self.get_response(request)


# ---------------------------------------------------------------------------
# @require_permission view decorator
# ---------------------------------------------------------------------------


def require_permission(
    permission: str,
    *,
    client: HearthClient | None = None,
    mode: str | None = None,
    client_id: str | None = None,
    client_secret: str | None = None,
    organization_id: str | None = None,
    resource: str | None = None,
) -> Callable:
    """View decorator that enforces a Hearth permission check on a specific view.

    Works with or without :class:`HearthDjangoMiddleware`, and sets
    ``request.hearth_token`` and ``request.hearth_claims`` for the view.

    Every argument left out comes from the Django setting of the same name, as
    for the middleware: ``mode`` from ``HEARTH_MODE``, and so on.

    :param permission: Permission string to require, e.g. ``"docs.write"``.
    :param client: A :class:`~hearth.client.HearthClient` instance.
    :param mode: ``"embedded"``, ``"introspection"``, or ``"decision"``.
    :param client_id: For ``mode="introspection"``.  Defaults to the client's own.
    :param client_secret: Required for ``mode="introspection"``.  Defaults to the
        client's own.
    :param organization_id: Accept only tokens issued in this organization.
    :param resource: Accept only tokens whose ``aud`` names this RFC 8707 resource.
    :raises ConfigurationError: at once for an empty *permission*; on a request,
        without a client, with an unknown mode, or in ``introspection`` mode
        without a client ID and secret.

    Usage::

        # settings.HEARTH_CLIENT (or an explicit client=) must be configured.
        @require_permission("docs.write")
        def my_view(request):
            return HttpResponse(request.hearth_claims.subject())

        # With another mode than the settings:
        @require_permission("docs.write", client=hearth_client, mode="decision")
        def my_view(request):
            ...
    """
    _named(permission)

    def decorator(view_func: Callable) -> Callable:
        def _check(request: HttpRequest) -> HttpResponse | None:
            token = getattr(request, "hearth_token", None) or _extract_bearer_environ(
                request.META
            )
            guard = _guard_from_settings(
                permission,
                client=client,
                mode=mode,
                client_id=client_id,
                client_secret=client_secret,
                organization_id=organization_id,
                resource=resource,
            )
            try:
                request.hearth_claims = guard.check(token)
            except _Refused as refusal:
                return _refusal_response(refusal)
            request.hearth_token = token
            return None

        if iscoroutinefunction(view_func):

            @wraps(view_func)
            async def async_wrapper(request: HttpRequest, *args, **kwargs):
                refusal = await sync_to_async(_check, thread_sensitive=False)(request)
                if refusal is not None:
                    return refusal
                return await view_func(request, *args, **kwargs)

            markcoroutinefunction(async_wrapper)
            return async_wrapper

        @wraps(view_func)
        def wrapper(request: HttpRequest, *args, **kwargs):
            refusal = _check(request)
            if refusal is not None:
                return refusal
            return view_func(request, *args, **kwargs)

        return wrapper

    return decorator
