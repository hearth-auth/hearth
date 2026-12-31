"""One token check behind the ASGI, WSGI, Django and FastAPI adapters."""

from __future__ import annotations

import asyncio
import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import anyio
import anyio.to_thread
import httpx
import pytest
import respx
import trio
from django.conf import settings as _django_settings

if not _django_settings.configured:
    _django_settings.configure(
        SECRET_KEY="test-hearth-only", DATABASES={}, INSTALLED_APPS=[]
    )
from django.http import HttpRequest, HttpResponse
from django.test import override_settings
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from jwt.algorithms import OKPAlgorithm

from hearth import HearthClient
from hearth.django import HearthDjangoMiddleware, require_permission
from hearth.errors import ConfigurationError, JWKSFetchError, TokenInvalidError
from hearth.fastapi import HearthFastAPIDep, VerifiedClaims
from hearth.fastapi import require_permission as fastapi_permission
from hearth.jwks import JwksCache
from hearth.middleware import (
    RequirePermissionMiddleware,
    WsgiPermissionMiddleware,
    _Refused,
)

from .signing import _PRIVATE_KEY, _PUBLIC_KEY, TEST_KID, sign_jwt, unsigned_jwt

BASE = "https://hearth.test"
ISSUER = f"{BASE}/realms/acme"
JWKS = {"keys": [{**OKPAlgorithm.to_jwk(_PUBLIC_KEY, as_dict=True), "kid": TEST_KID}]}
CREDS = {"client_id": "rs", "client_secret": "s"}


def token(**claims) -> str:
    return sign_jwt({"sub": "u1", **claims}, issuer=ISSUER)


SCHEME = "Bearer"


# ── One driver per adapter: (status, WWW-Authenticate, claims the handler saw) ──


def run_asgi(client, tok, *, permission="docs.edit", **opts):
    seen, start = [], {}

    async def app(scope, receive, send):
        seen.append(scope["state"]["hearth_claims"])
        await send({"type": "http.response.start", "status": 200, "headers": []})

    async def send(message):
        if message["type"] == "http.response.start":
            start.update(message)

    mw = RequirePermissionMiddleware(app, client=client, permission=permission, **opts)
    headers = [(b"authorization", f"{SCHEME} {tok}".encode())] if tok else []
    asyncio.run(mw({"type": "http", "headers": headers}, None, send))
    answer = dict(start["headers"]).get(b"www-authenticate", b"").decode()
    return start["status"], answer, seen


def run_wsgi(client, tok, *, permission="docs.edit", **opts):
    seen, start = [], []

    def app(environ, start_response):
        seen.append(environ["hearth.claims"])
        start_response("200 OK", [])
        return [b""]

    mw = WsgiPermissionMiddleware(app, client=client, permission=permission, **opts)
    environ = {"HTTP_AUTHORIZATION": f"{SCHEME} {tok}"} if tok else {}
    mw(environ, lambda status, headers: start.append((int(status[:3]), dict(headers))))
    return start[0][0], start[0][1].get("WWW-Authenticate", ""), seen


def django_request(tok):
    request = HttpRequest()
    if tok:
        request.META["HTTP_AUTHORIZATION"] = f"{SCHEME} {tok}"
    return request


def django_settings(client, permission=None, mode="embedded", **opts):
    values = {f"HEARTH_{k.upper()}": v for k, v in opts.items()}
    return override_settings(
        HEARTH_CLIENT=client, HEARTH_MODE=mode, HEARTH_PERMISSION=permission, **values
    )


def _run_django(tok, seen, handler):
    response = handler(django_request(tok))
    return response.status_code, response.get("WWW-Authenticate", ""), seen


def run_django_middleware(client, tok, *, permission="docs.edit", **opts):
    seen = []

    def view(request):
        seen.append(request.hearth_claims)
        return HttpResponse()

    with django_settings(client, permission, **opts):
        return _run_django(tok, seen, HearthDjangoMiddleware(view))


def run_django_decorator(client, tok, *, permission="docs.edit", **opts):
    seen = []

    @require_permission(permission)
    def view(request):
        seen.append(request.hearth_claims)
        return HttpResponse()

    with django_settings(client, **opts):
        return _run_django(tok, seen, view)


def run_fastapi(client, tok, *, permission="docs.edit", **opts):
    seen = []
    app = FastAPI()
    dep = HearthFastAPIDep(client=client, permission=permission, **opts)

    @app.get("/")
    def view(claims: VerifiedClaims = Depends(dep)):
        seen.append(
            SimpleNamespace(subject=lambda: claims.sub, get=claims.model_dump().get)
        )

    headers = {"Authorization": f"{SCHEME} {tok}"} if tok else {}
    response = TestClient(app).get("/", headers=headers)
    return response.status_code, response.headers.get("WWW-Authenticate", ""), seen


ADAPTERS = [
    run_asgi,
    run_wsgi,
    run_django_middleware,
    run_django_decorator,
    run_fastapi,
]
every_adapter = pytest.mark.parametrize("run", ADAPTERS)


@pytest.fixture
def hearth():
    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="testserver").pass_through()
        mock.get(f"{ISSUER}/.well-known/jwks.json").respond(json=JWKS)
        yield mock


def introspection_answers(hearth, **answer):
    answer = {"active": True, "mode": "introspection", **answer}
    return hearth.post(f"{ISSUER}/introspect").respond(json=answer)


# ── Embedded mode ──


@every_adapter
def test_handler_reads_the_verified_claims(run, hearth):
    status, _, seen = run(
        HearthClient(ISSUER, "acme"), token(permissions=["docs.edit"]), mode="embedded"
    )
    assert status == 200
    assert seen[0].subject() == "u1"


@every_adapter
def test_503_without_a_challenge_when_the_keys_cannot_be_fetched(run, hearth):
    hearth.get(f"{ISSUER}/.well-known/jwks.json").mock(side_effect=httpx.ConnectError)
    status, challenge, seen = run(
        HearthClient(ISSUER, "acme"), token(permissions=["docs.edit"]), mode="embedded"
    )
    assert (status, challenge, seen) == (503, "", [])


# ── Introspection and decision mode ──


@every_adapter
def test_introspection_mode_reads_the_live_permissions(run, hearth):
    route = introspection_answers(hearth, permissions=["docs.edit"], roles=["editor"])
    client = HearthClient(BASE, "acme", **CREDS)
    opts = {"mode": "introspection", **({} if run is run_fastapi else CREDS)}
    tok = token(
        permissions=["docs.delete"], roles=["admin"], org_groups=["/acme/leads"]
    )

    status, _, seen = run(client, tok, **opts)
    assert (status, route.call_count) == (200, 1)
    assert seen[0].get("permissions") == ["docs.edit"]
    assert seen[0].get("roles") == ["editor"]
    assert not seen[0].get("org_groups")
    assert run(client, tok, permission="docs.delete", **opts)[0] == 403


@every_adapter
@pytest.mark.parametrize(
    "creds", [{}, {"client_id": "api"}, {"client_secret": "s3cret"}]
)
def test_introspection_mode_without_credentials_is_refused(run, creds):
    client = HearthClient(BASE, "acme", **creds)
    with pytest.raises(ConfigurationError) as refused:
        run(client, token(), mode="introspection")
    assert refused.value.field == "client_secret"


@every_adapter
@pytest.mark.parametrize(
    ("answer", "status"),
    [({"active": False}, 401), ({"active": "true"}, 403), ({"mode": None}, 403)],
)
def test_introspection_answer_that_does_not_count(run, answer, status, hearth):
    introspection_answers(hearth, **{"permissions": ["docs.edit"], **answer})
    opts = {} if run is run_fastapi else CREDS
    client = HearthClient(BASE, "acme", **CREDS)
    got = run(client, token(permissions=["docs.edit"]), mode="introspection", **opts)
    assert (got[0], got[2]) == (status, [])


@every_adapter
@pytest.mark.parametrize("allowed", [True, False])
def test_decision_mode_asks_hearth(run, allowed, hearth):
    route = hearth.post(f"{BASE}/realms/acme/oauth/authorize").respond(
        json={"allowed": allowed}
    )
    status, _, _ = run(
        HearthClient(BASE, "acme"), token(permissions=["docs.edit"]), mode="decision"
    )
    assert (status, route.call_count) == (200 if allowed else 403, 1)


@every_adapter
@pytest.mark.parametrize("mode", ["introspection", "decision"])
def test_audience_counts_in_the_network_modes(run, mode, hearth):
    introspection_answers(hearth, permissions=["docs.edit"])
    hearth.post(f"{BASE}/realms/acme/oauth/authorize").respond(json={"allowed": True})
    client = HearthClient(BASE, "acme", audience="https://api.test", **CREDS)
    opts = {"mode": mode, **({} if run is run_fastapi else CREDS)}
    status, challenge, _ = run(client, token(), **opts)
    assert (status, challenge) == (401, 'Bearer realm="hearth", error="invalid_token"')
    assert run(client, token(aud=["hearth", "https://api.test"]), **opts)[0] == 200


@pytest.mark.parametrize("run", ADAPTERS[:-1])
@pytest.mark.parametrize("mode", ["embedded", "introspection"])
@pytest.mark.parametrize(
    ("scope", "claims"),
    [
        ({"organization_id": "org-a"}, {"oid": "org-a"}),
        ({"resource": "https://api.test"}, {"aud": ["hearth", "https://api.test"]}),
    ],
)
def test_organization_and_resource_scope(run, mode, scope, claims, hearth):
    introspection_answers(hearth, permissions=["docs.edit"])
    base = ISSUER if mode == "embedded" else BASE
    client = HearthClient(base, "acme", **CREDS)
    opts = {"mode": mode, **CREDS, **scope}
    inside = token(permissions=["docs.edit"], **claims)
    assert run(client, inside, **opts)[0] == 200
    outside = token(permissions=["docs.edit"], oid="org-b")
    assert run(client, outside, **opts)[0] == 403


@every_adapter
def test_unknown_mode_is_a_configuration_error(run):
    with pytest.raises(ConfigurationError, match="embeded"):
        run(HearthClient(ISSUER, "acme"), token(), mode="embeded")


def test_fastapi_decision_dependency_needs_a_permission(hearth):
    route = hearth.post(f"{BASE}/realms/acme/oauth/authorize").respond(
        json={"allowed": True}
    )
    auth = HearthFastAPIDep(client=HearthClient(BASE, "acme"), mode="decision")
    with pytest.raises(ConfigurationError, match="permission"):
        auth(SimpleNamespace(headers={"authorization": f"Bearer {token()}"}))
    app = FastAPI()

    def view(claims): ...

    view.__annotations__["claims"] = fastapi_permission("docs.edit", dep=auth)
    app.get("/")(view)

    headers = {"Authorization": f"Bearer {token()}"}
    assert TestClient(app).get("/", headers=headers).status_code == 200
    assert route.call_count == 1


# ── Django without a global permission ──


def django_without_permission(client, tok, **opts):
    request, ran = django_request(tok), []

    def view(req):
        ran.append(True)
        return HttpResponse()

    with django_settings(client, **opts):
        response = HearthDjangoMiddleware(view)(request)
    return response.status_code, ran, request


def test_django_refuses_a_bad_token_without_a_global_permission(hearth):
    client = HearthClient(ISSUER, "acme")
    for bad in ("garbage", unsigned_jwt({"sub": "u1", "aud": "hearth"})):
        status, ran, _ = django_without_permission(client, bad)
        assert (status, ran) == (401, [])

    status, ran, request = django_without_permission(client, None)
    assert (status, ran) == (200, [True])
    assert request.hearth_token is None and request.hearth_claims is None

    good = token()
    status, _, request = django_without_permission(client, good)
    assert (status, request.hearth_token) == (200, good)
    assert request.hearth_claims.subject() == "u1"


def test_django_decision_mode_hands_over_no_unchecked_token(hearth):
    """Without a permission there is nothing to ask, so the token stays unchecked."""
    client = HearthClient(BASE, "acme")
    status, ran, request = django_without_permission(client, token(), mode="decision")
    assert (status, ran) == (200, [True])
    assert request.hearth_token is None and request.hearth_claims is None


def test_django_decorator_follows_the_settings(hearth):
    @require_permission("docs.edit")
    def view(request):
        return HttpResponse()

    tok = token(permissions=["docs.edit"])
    with override_settings(HEARTH_BASE_URL=ISSUER, HEARTH_REALM_ID="acme"):
        assert view(django_request(tok)).status_code == 200
    with django_settings(HearthClient(ISSUER, "acme"), organization_id="org-a"):
        assert view(django_request(tok)).status_code == 403


# ── Key set ──


def test_a_withdrawn_key_stops_verifying(hearth):
    client = HearthClient(ISSUER, "acme")
    tok = token()
    client.verify_token(tok)
    hearth.get(f"{ISSUER}/.well-known/jwks.json").respond(json={"keys": []})
    client._jwks_cache._fetched_at = 0.0
    with pytest.raises(TokenInvalidError):
        client.verify_token(tok)


def test_a_token_without_a_kid_is_refused(hearth):
    import jwt

    no_kid = {k: v for k, v in JWKS["keys"][0].items() if k != "kid"}
    hearth.get(f"{ISSUER}/.well-known/jwks.json").respond(json={"keys": [no_kid]})
    claims = {"iss": ISSUER, "aud": "hearth", "exp": int(time.time()) + 60}
    with pytest.raises(TokenInvalidError, match="kid"):
        HearthClient(ISSUER, "acme").verify_token(
            jwt.encode(
                claims, _PRIVATE_KEY, algorithm="EdDSA", headers={"typ": "at+jwt"}
            )
        )


@pytest.mark.parametrize("document", [{"error": "x"}, ["x"], {"keys": "x"}])
def test_a_document_without_keys_is_a_fetch_error(document, hearth):
    hearth.get(f"{ISSUER}/.well-known/jwks.json").respond(json=document)
    with pytest.raises(JWKSFetchError):
        JwksCache(f"{ISSUER}/.well-known/jwks.json").get_key("k")


def test_threads_share_one_failing_fetch(hearth):
    calls = []

    def slow(request):
        calls.append(1)
        time.sleep(0.2)
        raise httpx.ReadTimeout("silent")

    hearth.get(f"{ISSUER}/.well-known/jwks.json").mock(side_effect=slow)
    cache = JwksCache(f"{ISSUER}/.well-known/jwks.json")
    errors, ready = [], threading.Barrier(6)

    def look_up():
        ready.wait()
        try:
            cache.get_key("k")
        except JWKSFetchError as exc:
            errors.append(exc)

    threads = [threading.Thread(target=look_up) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(errors) == 6
    assert len(calls) <= 2


def test_the_client_timeout_applies_to_the_key_fetch(hearth):
    client = HearthClient(ISSUER, "acme", timeout=3.0)
    client.verify_token(token())
    assert client._jwks_cache._http.timeout == httpx.Timeout(3.0)


def test_asgi_does_not_block_the_event_loop_while_it_fetches_keys(hearth):
    def slow(request):
        time.sleep(0.5)
        return httpx.Response(200, json=JWKS)

    hearth.get(f"{ISSUER}/.well-known/jwks.json").mock(side_effect=slow)

    async def ok(scope, receive, send): ...

    async def main() -> float:
        mw = RequirePermissionMiddleware(
            ok,
            client=HearthClient(ISSUER, "acme"),
            permission="docs.edit",
            mode="embedded",
        )
        auth = f"Bearer {token(permissions=['docs.edit'])}".encode()
        request = asyncio.create_task(
            mw({"type": "http", "headers": [(b"authorization", auth)]}, None, None)
        )
        longest, last = 0.0, time.monotonic()
        while not request.done():
            await asyncio.sleep(0.01)
            now = time.monotonic()
            longest, last = max(longest, now - last), now
        await request
        return longest

    assert asyncio.run(main()) < 0.3


# ── Sender-bound tokens ──


@every_adapter
@pytest.mark.parametrize("mode", ["embedded", "introspection", "decision"])
def test_a_dpop_bound_token_is_refused_with_the_reason(run, mode, hearth):
    introspection_answers(hearth, permissions=["docs.edit"])
    hearth.post(f"{BASE}/realms/acme/oauth/authorize").respond(json={"allowed": True})
    client = HearthClient(ISSUER if mode == "embedded" else BASE, "acme", **CREDS)
    opts = {"mode": mode, **({} if run is run_fastapi else CREDS)}
    bound = token(permissions=["docs.edit"], cnf={"jkt": "thumbprint"})
    status, challenge, seen = run(client, bound, **opts)
    assert (status, seen) == (401, [])
    assert 'error="invalid_token"' in challenge
    assert "does not check DPoP proofs" in challenge


@pytest.mark.parametrize("permission", [None, ""])
def test_a_permission_that_is_not_set_is_refused_at_setup(permission):
    client = HearthClient(BASE, "acme")
    dep = HearthFastAPIDep(client=client, mode="embedded")
    for set_up in (
        lambda: RequirePermissionMiddleware(
            None, client=client, permission=permission, mode="embedded"
        ),
        lambda: WsgiPermissionMiddleware(
            None, client=client, permission=permission, mode="embedded"
        ),
        lambda: require_permission(permission, client=client, mode="embedded"),
        lambda: fastapi_permission(permission, dep=dep),
    ):
        with pytest.raises(ConfigurationError, match="permission is empty"):
            set_up()


@pytest.mark.parametrize("permission", ["", [], 0, False])
def test_an_empty_django_permission_setting_is_refused_at_startup(permission):
    with (
        django_settings(HearthClient(BASE, "acme"), permission),
        pytest.raises(ConfigurationError, match="permission is empty"),
    ):
        HearthDjangoMiddleware(lambda request: HttpResponse())


def test_a_token_without_exp_is_refused(hearth):
    import jwt

    signed = jwt.encode(
        {"sub": "u1", "iss": ISSUER, "aud": "hearth"},
        _PRIVATE_KEY,
        algorithm="EdDSA",
        headers={"typ": "at+jwt", "kid": JWKS["keys"][0]["kid"]},
    )
    with pytest.raises(TokenInvalidError, match="exp"):
        HearthClient(ISSUER, "acme").verify_token(signed)


@every_adapter
def test_the_bearer_scheme_ignores_case(run, hearth, monkeypatch):
    monkeypatch.setitem(globals(), "SCHEME", "bearer")
    client = HearthClient(ISSUER, "acme")
    status, _, seen = run(client, token(permissions=["docs.edit"]), mode="embedded")
    assert (status, len(seen)) == (200, 1)


@pytest.mark.parametrize("held", ["no-docs.edit-here", {"docs.edit": False}])
@every_adapter
def test_permissions_count_only_as_a_list(run, held, hearth):
    client = HearthClient(ISSUER, "acme")
    status, _, seen = run(client, token(permissions=held), mode="embedded")
    assert status in (401, 403) and seen == []
    assert not client.has_permission(token(permissions=held), "docs.edit")
    assert not client.has_role(token(roles=held), "docs.edit")
    assert not client.in_group(token(groups=held), "docs.edit")


def test_an_empty_cnf_is_refused(hearth):
    with pytest.raises(TokenInvalidError, match="DPoP"):
        HearthClient(ISSUER, "acme").verify_token(token(cnf={}))


@pytest.mark.parametrize("allowed", ["true", 1, None])
@every_adapter
def test_decision_mode_accepts_only_a_json_true(run, allowed, hearth):
    hearth.post(f"{BASE}/realms/acme/oauth/authorize").respond(
        json={"allowed": allowed}
    )
    status, _, seen = run(HearthClient(BASE, "acme"), token(), mode="decision")
    assert (status, seen) == (403, [])


@pytest.mark.parametrize("mode", ["embedded", "introspection"])
def test_the_fastapi_audience_replaces_the_clients(mode, hearth):
    introspection_answers(hearth, permissions=["docs.edit"])
    client = HearthClient(ISSUER if mode == "embedded" else BASE, "acme", **CREDS)
    for aud, status in (("https://api.test", 200), ("hearth", 401)):
        tok = token(permissions=["docs.edit"], aud=aud)
        got, _, _ = run_fastapi(client, tok, mode=mode, audience="https://api.test")
        assert got == status


def test_an_odd_key_entry_is_skipped(hearth):
    odd = {**JWKS["keys"][0], "kid": ["k"]}
    hearth.get(f"{ISSUER}/.well-known/jwks.json").respond(
        json={"keys": [odd, *JWKS["keys"]]}
    )
    HearthClient(ISSUER, "acme").verify_token(token())


def test_a_slow_answer_cannot_outlast_the_timeout():
    class Drip(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            try:
                for _ in range(100):
                    self.wfile.write(b" ")
                    self.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass

        def log_message(self, *args): ...

    server = ThreadingHTTPServer(("127.0.0.1", 0), Drip)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        cache = JwksCache(f"http://127.0.0.1:{server.server_port}/", timeout=0.5)
        began = time.monotonic()
        with pytest.raises(JWKSFetchError, match="timeout"):
            cache.get_key("k")
        assert time.monotonic() - began < 2
    finally:
        server.shutdown()
        server.server_close()


def test_the_asgi_middleware_runs_under_trio(hearth):
    status = []

    async def ok(scope, receive, send):
        status.append(200)

    mw = RequirePermissionMiddleware(
        ok, client=HearthClient(ISSUER, "acme"), permission="docs.edit", mode="embedded"
    )
    auth = f"Bearer {token(permissions=['docs.edit'])}".encode()
    scope = {"type": "http", "headers": [(b"authorization", auth)]}
    trio.run(mw, scope, None, None)
    assert status == [200]


@pytest.mark.parametrize(
    ("typ", "accepted"),
    [
        ("at+jwt", True),
        ("application/at+jwt", True),
        ("AT+JWT", True),
        ("rt+jwt", False),
        ("JWT", False),
        ("aat+jwt", False),
        ("", False),
        (None, False),
        (["at+jwt"], False),
    ],
)
def test_only_an_access_token_header_is_accepted(typ, accepted, hearth):
    header = {"alg": "EdDSA", "kid": TEST_KID}
    if typ is not None:
        header["typ"] = typ
    claims = {"iss": ISSUER, "aud": "hearth", "exp": int(time.time()) + 60}

    def segment(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()

    signed = ".".join(segment(json.dumps(part).encode()) for part in (header, claims))
    signed += "." + segment(_PRIVATE_KEY.sign(signed.encode()))
    client = HearthClient(ISSUER, "acme")
    if accepted:
        client.verify_token(signed)
    else:
        with pytest.raises(TokenInvalidError, match=r"typ is .*before v5\.0\.0"):
            client.verify_token(signed)


@pytest.mark.parametrize(
    "timeout", [None, httpx.Timeout(5.0), httpx.Timeout(5.0, read=None)]
)
def test_every_httpx_timeout_works_for_the_key_fetch(timeout, hearth):
    HearthClient(ISSUER, "acme", timeout=timeout).verify_token(token())


class _SlowGuard:
    def __init__(self):
        self.started = threading.Semaphore(0)
        self.release = threading.Event()

    def check(self, _token):
        self.started.release()
        self.release.wait(5)


def _slow_middleware():
    async def app(scope, receive, send):
        pass

    mw = RequirePermissionMiddleware(
        app,
        client=HearthClient(ISSUER, "acme"),
        permission="docs.edit",
        mode="embedded",
    )
    mw._guard = _SlowGuard()
    return mw, mw._guard


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_waiting_checks_leave_the_shared_threads_free(backend):
    mw, guard = _slow_middleware()

    async def main():
        async with anyio.create_task_group() as tasks:
            for _ in range(60):
                tasks.start_soon(mw, {"type": "http", "headers": []}, None, None)
            await anyio.sleep(0.2)
            try:
                with anyio.fail_after(1):
                    await anyio.to_thread.run_sync(int)
            finally:
                guard.release.set()

    anyio.run(main, backend=backend)


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_a_time_limit_around_the_middleware_ends_the_check(backend):
    mw, guard = _slow_middleware()

    async def main():
        began = time.monotonic()
        try:
            with pytest.raises(TimeoutError):
                with anyio.fail_after(0.2):
                    await mw({"type": "http", "headers": []}, None, None)
            assert time.monotonic() - began < 2
        finally:
            guard.release.set()

    anyio.run(main, backend=backend)


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_checks_that_nobody_waits_for_still_count(backend):
    mw, guard = _slow_middleware()
    refuse = _Refused(401, "junk")
    began = []

    def check(_token):
        began.append(1)
        guard.release.wait(5)
        raise refuse

    guard.check = check
    status = []

    async def send(message):
        status.append(message.get("status"))

    async def request(limit):
        with anyio.move_on_after(limit):
            await mw({"type": "http", "headers": []}, None, send)

    async def main():
        try:
            for _ in range(3):
                async with anyio.create_task_group() as tasks:
                    for _ in range(50):
                        tasks.start_soon(request, 0.2)
            assert len(began) <= 40
        finally:
            guard.release.set()
        await request(5)
        assert status[0] == 401

    anyio.run(main, backend=backend)
