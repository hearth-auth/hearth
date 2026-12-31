---
title: Authenticate a Django app with Hearth
sidebar_label: Django
description: >
  Protect Django views with Hearth tokens using the dedicated Django middleware adapter.
  Covers HearthDjangoMiddleware, the @require_permission decorator, and Django settings configuration.
---

# Authenticate a Django app with Hearth

This guide is for **Django developers** who want to protect views with Hearth tokens. The `hearth-sdk` package ships a dedicated Django middleware adapter — `hearth.django` — that integrates with Django's `MIDDLEWARE` settings list, attaches the verified token to every request, and provides a `@require_permission` per-view decorator.

:::note[Dedicated adapter vs generic WSGI middleware]
This page covers the `hearth.django` adapter, which reads its configuration from Django's `settings.py` and sets `request.hearth_claims` on every request. For **Flask** or any other WSGI application, use the generic [`WsgiPermissionMiddleware`](./python.mdx#middleware) from `hearth.middleware` instead.
:::

## Install

```bash
pip install hearth-sdk django
```

## Configure Django settings

Add `HearthDjangoMiddleware` to your `MIDDLEWARE` list and supply at least one Hearth client config:

```python
# settings.py
import os
from hearth import HearthClient

# Option A — pre-built client (preferred)
HEARTH_CLIENT = HearthClient(
    base_url=os.environ["HEARTH_BASE_URL"],
    realm_id=os.environ["HEARTH_REALM_ID"],
)

HEARTH_MODE = "embedded"   # "embedded" | "introspection" | "decision"

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    # ... other middleware ...
    "hearth.django.HearthDjangoMiddleware",
]
```

The middleware checks the Bearer token of every request and sets two attributes:

- `request.hearth_claims` — the claims of the checked token (`subject()`, `hasPermission()`, `organization_id()`, `get()`).
- `request.hearth_token` — the raw JWT string.

Both are `None` when the request carries no Bearer token. A token that is sent must be valid: a bad one gets `401`, and the view does not run.

In `"decision"` mode without `HEARTH_PERMISSION` there is no permission to ask Hearth about, so both stay `None` until `@require_permission` has checked the token.

:::tip[Building the client automatically]
You can omit `HEARTH_CLIENT` and set `HEARTH_BASE_URL` + `HEARTH_REALM_ID` instead. The adapter then builds one `HearthClient`, which the middleware and the decorator share. The pre-built `HEARTH_CLIENT` option is preferred because you can reuse the client in other code.
:::

:::note[Audience]
Token verification always checks `aud` against the client's `audience`, default `"hearth"` — the audience Hearth mints when a client names no resource. If your API is registered as a protected resource, build `HEARTH_CLIENT` with its resource URI: `HearthClient(..., audience="https://api.example.com")`. A client built from `HEARTH_BASE_URL` + `HEARTH_REALM_ID` uses the default. The client ID is not the audience.
:::

## Access the token in a view

```python
# views.py
from django.http import JsonResponse

def profile(request):
    if request.hearth_claims is None:
        return JsonResponse({"error": "unauthorized"}, status=401)
    return JsonResponse({"user": request.hearth_claims.subject()})
```

Checking `request.hearth_claims` directly is useful for views that serve both authenticated and anonymous users. For views that always require a valid token, use the `@require_permission` decorator or the global permission gate.

## Per-view `@require_permission` decorator

Use `@require_permission` to gate individual views on a specific permission:

```python
# views.py
from django.http import JsonResponse
from hearth.django import require_permission

@require_permission("docs.read")
def list_docs(request):
    return JsonResponse({"docs": []})

@require_permission("docs.write")
def create_doc(request):
    return JsonResponse({"created": True, "by": request.hearth_claims.subject()})
```

The decorator works with or without `HearthDjangoMiddleware`. It uses the same `HEARTH_*` settings; an argument such as `mode="decision"` overrides the setting for one view.

Views protected by `@require_permission` return:
- `401 Unauthorized` (`WWW-Authenticate: Bearer realm="hearth"`) — no token, or a bad one (`error="invalid_token"`).
- `403 Forbidden` — the token lacks the required permission, or Hearth could not be asked in `"introspection"` or `"decision"` mode.
- `503 Service Unavailable` — `"embedded"` mode could not fetch the keys to verify the token.
- `401 Unauthorized` (`WWW-Authenticate: Bearer realm="hearth", error="required_action"`) — token has `token_type: "required_action"` (user must complete a pending required action before accessing the API).

## Global permission gate

Set `HEARTH_PERMISSION` in `settings.py` to require a permission on **every** request the middleware processes:

```python
# settings.py
HEARTH_PERMISSION = "app.access"
```

Any request whose token lacks `app.access` receives `403 Forbidden`. Requests without a token receive `401 Unauthorized`.

## Django settings reference

| Setting | Type | Default | Description |
|---------|------|---------|-------------|
| `HEARTH_CLIENT` | `HearthClient` | — | Pre-built client (preferred). |
| `HEARTH_BASE_URL` | `str` | — | Hearth server URL. Used when `HEARTH_CLIENT` is absent. |
| `HEARTH_REALM_ID` | `str` | — | Target realm name. Used when `HEARTH_CLIENT` is absent. |
| `HEARTH_MODE` | `str` | `"embedded"` | Authorization mode: `"embedded"`, `"introspection"`, or `"decision"`. |
| `HEARTH_PERMISSION` | `str` | — | When set, every request must carry a token with this permission. An empty value is an error at startup. |
| `HEARTH_CLIENT_ID` | `str` | the client's | Required for `"introspection"` mode. |
| `HEARTH_CLIENT_SECRET` | `str` | the client's | Required for `"introspection"` mode — introspection serves confidential clients only. |
| `HEARTH_ORGANIZATION_ID` | `str` | — | Accept only tokens issued in this organization. |
| `HEARTH_RESOURCE` | `str` | — | Accept only tokens whose `aud` names this RFC 8707 resource. |

## Permission delivery modes

The `HEARTH_MODE` / `mode=` parameter is always explicit — the adapter never auto-detects the mode from JWT claim presence (per spec §15.3). An unknown mode raises `ConfigurationError`:

| Mode | How it works | When to use |
|------|-------------|-------------|
| `"embedded"` (default) | Permissions baked into the JWT at issuance. Zero extra network calls on the hot path. | Most services |
| `"decision"` | Live per-request `POST /oauth/authorize`. Fail-closed on errors. | When post-issuance role changes must take effect immediately |
| `"introspection"` | `POST /realms/{id}/introspect` (RFC 7662). Echoes a `mode` field that is validated. | Stateless resource servers delegating trust to the authorization server |

In `"introspection"` and `"decision"` mode the SDK checks the token's audience and leaves the signature to Hearth.

Introspection mode requires `HEARTH_CLIENT_ID` and `HEARTH_CLIENT_SECRET` — Hearth answers a
public client (no secret) with `401 invalid_client`, so every request would be denied:

```python
# settings.py
HEARTH_MODE          = "introspection"
HEARTH_CLIENT_ID     = "<resource-server-client-id>"
HEARTH_CLIENT_SECRET = os.environ["HEARTH_CLIENT_SECRET"]
```

## Required-action tokens

Hearth never issues a token to a user with pending required actions (e.g. email verification, MFA enrollment): a browser login runs them at `/required-action/{ACTION}` before any code is issued, and a REST login answers `400 required_actions_pending`. As a defence, should a token with `token_type: "required_action"` ever be presented, both `HearthDjangoMiddleware` and `@require_permission` automatically return `401 Unauthorized` with `WWW-Authenticate: Bearer realm="hearth", error="required_action"` — no extra handling is needed in views.

## Full working example

```python
# settings.py
import os
from hearth import HearthClient

HEARTH_CLIENT = HearthClient(
    base_url=os.environ["HEARTH_BASE_URL"],
    realm_id=os.environ["HEARTH_REALM_ID"],
)
HEARTH_MODE = "embedded"

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    # ...
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "hearth.django.HearthDjangoMiddleware",
]

ROOT_URLCONF = "myapp.urls"
```

```python
# views.py
from django.http import JsonResponse
from hearth.django import require_permission

def profile(request):
    """Works for both authenticated and anonymous users."""
    if request.hearth_claims is None:
        return JsonResponse({"authenticated": False})
    return JsonResponse({"user": request.hearth_claims.subject()})

@require_permission("docs.read")
def list_docs(request):
    return JsonResponse({"docs": []})

@require_permission("docs.write")
def create_doc(request):
    return JsonResponse({"created": True})
```

```python
# urls.py
from django.urls import path
from . import views

urlpatterns = [
    path("profile/",  views.profile),
    path("docs/",     views.list_docs),
    path("docs/new/", views.create_doc),
]
```

## Next steps

- [Python SDK quickstart](./python.mdx) — `HearthClient`, PKCE login, and the generic WSGI/ASGI middleware for Flask and Starlette
- [FastAPI adapter](./python-fastapi.md) — `Depends()` injection, `VerifiedClaims`, and the `require_permission()` type alias for FastAPI
- [RBAC guide](/docs/rbac) — roles, groups, permissions, and JWT claim structure
- [Permission delivery modes](./python.mdx#permission-delivery-modes) — full comparison of embedded, introspection, and decision modes
