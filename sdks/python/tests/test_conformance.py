"""Spec conformance tests for §4 Claims, §5 Errors, §6 Middleware, §12 Admin.

TDD: written before implementation. Run with `pytest sdks/python/tests/`.
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import httpx
import pytest

from hearth.claims import Claims

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
from .signing import install_test_key, sign_jwt


def _make_jwt(payload: dict) -> str:
    """Build a JWT signed with the suite's test key.

    The embedded-mode gates verify before reading claims, so a token that is
    meant to be accepted must be signed. Use ``unsigned_jwt`` for the forgery
    side of a test.
    """
    return sign_jwt(payload)


# ---------------------------------------------------------------------------
# §4 Claims — new methods
# ---------------------------------------------------------------------------


class TestClaimsNewMethods:
    """Tests for spec §4 methods added in this conformance pass."""

    def test_scope_returns_space_delimited_string(self):
        c = Claims({"scope": "openid profile email"})
        assert c.scope() == "openid profile email"

    def test_scope_returns_empty_string_when_absent(self):
        c = Claims({})
        assert c.scope() == ""

    def test_in_group_true_when_group_present(self):
        c = Claims({"groups": ["eng", "admin"]})
        assert c.in_group("eng") is True

    def test_in_group_false_when_group_absent(self):
        c = Claims({"groups": ["eng"]})
        assert c.in_group("admin") is False

    def test_in_group_false_when_claim_absent(self):
        c = Claims({})
        assert c.in_group("eng") is False

    def test_in_org_true_when_oid_matches(self):
        c = Claims({"oid": "org_abc"})
        assert c.in_org("org_abc") is True

    def test_in_org_false_when_oid_differs(self):
        c = Claims({"oid": "org_abc"})
        assert c.in_org("org_xyz") is False

    def test_in_org_false_when_claim_absent(self):
        c = Claims({})
        assert c.in_org("org_abc") is False

    def test_token_type_returns_value(self):
        c = Claims({"token_type": "access"})
        assert c.token_type() == "access"

    def test_token_type_returns_empty_string_when_absent(self):
        c = Claims({})
        assert c.token_type() == ""

    def test_token_type_required_action(self):
        c = Claims({"token_type": "required_action"})
        assert c.token_type() == "required_action"

    def test_organization_id_returns_oid(self):
        c = Claims({"oid": "org_123"})
        assert c.organization_id() == "org_123"

    def test_organization_id_returns_none_when_absent(self):
        c = Claims({})
        assert c.organization_id() is None

    def test_org_groups_returns_list(self):
        c = Claims({"org_groups": ["/acme/eng", "/acme/admin"]})
        assert c.org_groups() == ["/acme/eng", "/acme/admin"]

    def test_org_groups_returns_empty_list_when_absent(self):
        c = Claims({})
        assert c.org_groups() == []

    def test_existing_has_role_still_works(self):
        c = Claims({"roles": ["admin"]})
        assert c.hasRole("admin") is True
        assert c.hasRole("user") is False

    def test_existing_has_permission_still_works(self):
        c = Claims({"permissions": ["docs.write"]})
        assert c.hasPermission("docs.write") is True

    def test_scopes_list_still_works(self):
        c = Claims({"scope": "openid profile"})
        assert c.scopes() == ["openid", "profile"]


# ---------------------------------------------------------------------------
# §5 Errors — RequiredActionError
# ---------------------------------------------------------------------------


class TestRequiredActionError:
    def test_is_hearth_sdk_error(self):
        from hearth.errors import HearthSdkError, RequiredActionError

        err = RequiredActionError(required_actions=["VERIFY_EMAIL"])
        assert isinstance(err, HearthSdkError)

    def test_required_actions_field(self):
        from hearth.errors import RequiredActionError

        err = RequiredActionError(required_actions=["VERIFY_EMAIL", "UPDATE_PASSWORD"])
        assert err.required_actions == ["VERIFY_EMAIL", "UPDATE_PASSWORD"]

    def test_has_no_redirect_uri(self):
        # The server never supplies an interstitial URL: pending actions are
        # run by Hearth itself during /authorize.
        from hearth.errors import RequiredActionError

        err = RequiredActionError(required_actions=["VERIFY_EMAIL"])
        assert not hasattr(err, "redirect_uri")

    def test_has_human_readable_message(self):
        from hearth.errors import RequiredActionError

        err = RequiredActionError(required_actions=["VERIFY_EMAIL"])
        assert "VERIFY_EMAIL" in str(err)

    def test_empty_required_actions(self):
        from hearth.errors import RequiredActionError

        err = RequiredActionError(required_actions=[])
        assert err.required_actions == []


# ---------------------------------------------------------------------------
# §6 Middleware — required_action token_type → 401
# ---------------------------------------------------------------------------


class TestWsgiRequiredAction:
    """WSGI middleware must return 401 (not 403) on required_action tokens."""

    def _client(self):
        from hearth.client import HearthClient

        return install_test_key(
            HearthClient("http://localhost:8420", realm_id="realm-1")
        )

    def _environ(self, token: str | None = None) -> dict:
        environ = {"REQUEST_METHOD": "GET", "PATH_INFO": "/api/data"}
        if token:
            environ["HTTP_AUTHORIZATION"] = f"Bearer {token}"
        return environ

    def _start_response(self):
        calls = []

        def sr(status, headers):
            calls.append((status, headers))

        sr.calls = calls
        return sr

    def test_required_action_token_returns_401(self):
        from hearth.middleware import WsgiPermissionMiddleware

        token = _make_jwt(
            {
                "token_type": "required_action",
                "required_actions": ["VERIFY_EMAIL"],
                "permissions": ["docs.write"],
            }
        )
        inner = MagicMock(return_value=[b"ok"])
        mw = WsgiPermissionMiddleware(
            inner, client=self._client(), permission="docs.write", mode="embedded"
        )
        sr = self._start_response()
        mw(self._environ(token), sr)
        assert sr.calls[0][0].startswith("401")
        inner.assert_not_called()

    def test_regular_access_token_not_affected(self):
        from hearth.middleware import WsgiPermissionMiddleware

        token = _make_jwt(
            {
                "token_type": "access",
                "permissions": ["docs.write"],
            }
        )
        inner = MagicMock(return_value=[b"ok"])
        mw = WsgiPermissionMiddleware(
            inner, client=self._client(), permission="docs.write", mode="embedded"
        )
        sr = self._start_response()
        mw(self._environ(token), sr)
        assert sr.calls == []  # inner was called — no auth failure
        inner.assert_called_once()


class TestAsgiRequiredAction:
    """ASGI middleware must return 401 (not 403) on required_action tokens."""

    def _client(self):
        from hearth.client import HearthClient

        return install_test_key(
            HearthClient("http://localhost:8420", realm_id="realm-1")
        )

    def _scope(self, token: str | None = None) -> dict:
        headers = []
        if token:
            headers.append((b"authorization", f"Bearer {token}".encode()))
        return {"type": "http", "headers": headers}

    async def _collect_response(self, app, scope) -> dict:
        messages = []

        async def receive():
            return {"type": "http.request"}

        async def send(msg):
            messages.append(msg)

        await app(scope, receive, send)
        return {
            "status": messages[0]["status"] if messages else None,
            "body": messages[1]["body"] if len(messages) > 1 else b"",
        }

    @pytest.mark.asyncio
    async def test_required_action_token_returns_401(self):
        from hearth.middleware import RequirePermissionMiddleware

        token = _make_jwt(
            {
                "token_type": "required_action",
                "required_actions": ["VERIFY_EMAIL"],
                "permissions": ["docs.write"],
            }
        )

        async def inner(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        mw = RequirePermissionMiddleware(
            inner, client=self._client(), permission="docs.write", mode="embedded"
        )
        resp = await self._collect_response(mw, self._scope(token))
        assert resp["status"] == 401

    @pytest.mark.asyncio
    async def test_regular_access_token_not_affected(self):
        from hearth.middleware import RequirePermissionMiddleware

        token = _make_jwt(
            {
                "token_type": "access",
                "permissions": ["docs.write"],
            }
        )

        async def inner(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        mw = RequirePermissionMiddleware(
            inner, client=self._client(), permission="docs.write", mode="embedded"
        )
        resp = await self._collect_response(mw, self._scope(token))
        assert resp["status"] == 200


# ---------------------------------------------------------------------------
# §12 Admin — clients, roles, groups, org memberships
# ---------------------------------------------------------------------------


class TestAdminClients:
    def _admin(self):
        from hearth.admin import AdminClient

        return AdminClient(
            "http://localhost:8420", "tok", "11111111-1111-1111-1111-111111111111"
        )

    def test_list_clients(self, respx_mock):
        respx_mock.get("http://localhost:8420/admin/applications").mock(
            return_value=httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "client_id": "c1",
                            "client_name": "My App",
                            "redirect_uris": [],
                        }
                    ],
                    "next_cursor": None,
                },
            )
        )
        result = self._admin().list_clients()
        assert len(result.items) == 1
        assert result.items[0].id == "c1"

    def test_list_realms_passes_cursor_and_limit(self, respx_mock):
        route = respx_mock.get("http://localhost:8420/admin/realms").mock(
            return_value=httpx.Response(
                200,
                json={
                    "items": [
                        {"id": "r1", "name": "realm-1", "status": "REALM_STATUS_ACTIVE"}
                    ],
                    "next_cursor": "50",
                },
            )
        )
        page = self._admin().list_realms(cursor="0", limit=50)
        params = route.calls.last.request.url.params
        assert params["cursor"] == "0"
        assert params["limit"] == "50"
        assert [r.name for r in page.items] == ["realm-1"]
        assert page.next_cursor == "50"

    def test_get_client(self, respx_mock):
        respx_mock.get("http://localhost:8420/admin/applications/c1").mock(
            return_value=httpx.Response(
                200,
                json={"client_id": "c1", "client_name": "My App", "redirect_uris": []},
            )
        )
        result = self._admin().get_client("c1")
        assert result.id == "c1"

    def test_create_client(self, respx_mock):
        from hearth.types import CreateClientRequest

        respx_mock.post("http://localhost:8420/admin/applications").mock(
            return_value=httpx.Response(
                201,
                json={
                    "client_id": "c2",
                    "client_name": "New App",
                    "redirect_uris": ["https://app/cb"],
                },
            )
        )
        req = CreateClientRequest(
            name="New App", redirect_uris=["https://app/cb"], trust_level="third_party"
        )
        result = self._admin().create_client(req)
        assert result.id == "c2"

    def test_update_client(self, respx_mock):
        from hearth.types import UpdateClientRequest

        respx_mock.patch("http://localhost:8420/admin/applications/c1").mock(
            return_value=httpx.Response(
                200,
                json={
                    "client_id": "c1",
                    "client_name": "Updated App",
                    "redirect_uris": [],
                },
            )
        )
        req = UpdateClientRequest(name="Updated App")
        result = self._admin().update_client("c1", req)
        assert result.name == "Updated App"

    def test_delete_client(self, respx_mock):
        respx_mock.delete("http://localhost:8420/admin/applications/c1").mock(
            return_value=httpx.Response(204)
        )
        self._admin().delete_client("c1")  # no error = success


# Server-shaped bodies: the generated models decode every success body and
# check formats (UUID ids, proto enum names), so fixtures must match the
# JSON the server sends (docs/api/openapi.json, tests/openapi_contract.rs).
REALM = "55555555-5555-4555-8555-555555555555"
R1 = "11111111-1111-4111-8111-111111111111"
R2 = "22222222-2222-4222-8222-222222222222"
G1 = "33333333-3333-4333-8333-333333333333"
G2 = "44444444-4444-4444-8444-444444444444"


def _role(role_id, name, description=None, permissions=()):
    return {
        "id": role_id,
        "realm_id": REALM,
        "name": name,
        "description": description,
        "permissions": list(permissions),
        "parent_roles": [],
        "scope_kind": "realm",
        "status": "active",
        "yaml_managed": False,
        "created_at": 1,
        "updated_at": 1,
    }


def _group(group_id, name, description=None):
    return {
        "id": group_id,
        "realm_id": REALM,
        "name": name,
        "slug": name,
        "description": description,
        "yaml_managed": False,
        "created_at": 1,
        "updated_at": 1,
    }


class TestAdminRoles:
    def _admin(self):
        from hearth.admin import AdminClient

        return AdminClient(
            "http://localhost:8420", "tok", "11111111-1111-1111-1111-111111111111"
        )

    def test_list_roles(self, respx_mock):
        respx_mock.get("http://localhost:8420/admin/roles").mock(
            return_value=httpx.Response(
                200, json={"items": [_role(R1, "admin")], "next_cursor": None}
            )
        )
        result = self._admin().list_roles()
        assert len(result.items) == 1
        assert result.items[0].name == "admin"

    def test_get_role(self, respx_mock):
        respx_mock.get(f"http://localhost:8420/admin/roles/{R1}").mock(
            return_value=httpx.Response(
                200, json=_role(R1, "admin", permissions=["user.read"])
            )
        )
        result = self._admin().get_role(R1)
        assert result.id == R1
        assert result.permissions == ["user.read"]

    def test_create_role(self, respx_mock):
        from hearth.types import CreateRoleRequest

        route = respx_mock.post("http://localhost:8420/admin/roles").mock(
            return_value=httpx.Response(201, json=_role(R2, "editor", "Can edit"))
        )
        req = CreateRoleRequest(
            name="editor", description="Can edit", permissions=["a.b"]
        )
        result = self._admin().create_role(req)
        assert result.id == R2
        sent = json.loads(route.calls.last.request.content)
        assert sent == {
            "name": "editor",
            "description": "Can edit",
            "permissions": ["a.b"],
        }

    def test_update_role(self, respx_mock):
        from hearth.types import UpdateRoleRequest

        respx_mock.patch(f"http://localhost:8420/admin/roles/{R1}").mock(
            return_value=httpx.Response(200, json=_role(R1, "superadmin"))
        )
        req = UpdateRoleRequest(name="superadmin")
        result = self._admin().update_role(R1, req)
        assert result.name == "superadmin"

    def test_delete_role(self, respx_mock):
        respx_mock.delete(f"http://localhost:8420/admin/roles/{R1}").mock(
            return_value=httpx.Response(204)
        )
        self._admin().delete_role(R1)


class TestAdminGroups:
    def _admin(self):
        from hearth.admin import AdminClient

        return AdminClient(
            "http://localhost:8420", "tok", "11111111-1111-1111-1111-111111111111"
        )

    def test_list_groups(self, respx_mock):
        respx_mock.get("http://localhost:8420/admin/groups").mock(
            return_value=httpx.Response(
                200,
                json={
                    "items": [_group(G1, "engineering")],
                    "next_cursor": None,
                    "total": 1,
                },
            )
        )
        result = self._admin().list_groups()
        assert len(result.items) == 1
        assert result.items[0].name == "engineering"

    def test_get_group(self, respx_mock):
        respx_mock.get(f"http://localhost:8420/admin/groups/{G1}").mock(
            return_value=httpx.Response(200, json=_group(G1, "engineering"))
        )
        result = self._admin().get_group(G1)
        assert result.id == G1
        assert result.slug == "engineering"

    def test_create_group(self, respx_mock):
        from hearth.types import CreateGroupRequest

        route = respx_mock.post("http://localhost:8420/admin/groups").mock(
            return_value=httpx.Response(201, json=_group(G2, "design"))
        )
        req = CreateGroupRequest(name="design", slug="design")
        result = self._admin().create_group(req)
        assert result.id == G2
        sent = json.loads(route.calls.last.request.content)
        assert sent == {"name": "design", "slug": "design"}

    def test_update_group(self, respx_mock):
        from hearth.types import UpdateGroupRequest

        respx_mock.patch(f"http://localhost:8420/admin/groups/{G1}").mock(
            return_value=httpx.Response(200, json=_group(G1, "infra", "Infrastructure"))
        )
        req = UpdateGroupRequest(name="infra", description="Infrastructure")
        result = self._admin().update_group(G1, req)
        assert result.name == "infra"

    def test_delete_group(self, respx_mock):
        respx_mock.delete(f"http://localhost:8420/admin/groups/{G1}").mock(
            return_value=httpx.Response(204)
        )
        self._admin().delete_group(G1)


class TestAdminOrgMembersRemoved:
    """Hearth serves no ``/admin/orgs`` route.

    There is no ``/admin/orgs`` and no ``/admin/orgs/{id}/members`` in the axum
    router, so every one of these methods 404'd and was removed (audit
    2026-08-28 §25.19). Organizations are administered at
    ``/admin/organizations`` (``AdminClient.create_organization`` and the
    rest); membership itself has no admin route.
    """

    def test_admin_client_exposes_no_org_member_methods(self):
        from hearth.admin import AdminClient

        dead = [
            "list_org_members",
            "add_org_member",
            "remove_org_member",
            "get_org_member",
            "update_org_member",
        ]
        present = [name for name in dead if hasattr(AdminClient, name)]
        assert present == [], (
            f"AdminClient still exposes dead /admin/orgs methods: {present}"
        )

    def test_org_member_types_are_not_exported(self):
        import hearth

        dead = ["OrgMember", "AddOrgMemberRequest", "UpdateOrgMemberRequest"]
        present = [name for name in dead if hasattr(hearth, name)]
        assert present == [], (
            f"hearth still exports dead org-membership types: {present}"
        )


# ---------------------------------------------------------------------------
# §12 Admin — HTTP verb contract (audit 2026-08-28 §25.4)
# ---------------------------------------------------------------------------


@pytest.mark.respx(base_url="http://localhost:8420")
class TestAdminMutationVerbs:
    """Every Hearth admin mutation is a ``PATCH``.

    ``PUT`` gets a bare 405 from the server's method router — no body, no
    error code — so the verb is part of the wire contract. These tests assert
    the method actually put on the wire, not just that a mocked call returned.
    """

    def _admin(self):
        from hearth.admin import AdminClient

        return AdminClient(
            "http://localhost:8420", "tok", "11111111-1111-1111-1111-111111111111"
        )

    def test_update_user_sends_patch(self, respx_mock):
        from hearth.types import UpdateUserRequest

        route = respx_mock.patch("http://localhost:8420/admin/users/u1").mock(
            return_value=httpx.Response(
                200,
                json={
                    "id": "u1",
                    "email": "a@b.c",
                    "display_name": "New",
                    "status": "USER_STATUS_ACTIVE",
                },
            )
        )
        self._admin().update_user("u1", UpdateUserRequest(display_name="New"))
        assert route.called
        assert route.calls.last.request.method == "PATCH"

    def test_update_client_sends_patch_to_applications(self, respx_mock):
        from hearth.types import UpdateClientRequest

        route = respx_mock.patch("http://localhost:8420/admin/applications/c1").mock(
            return_value=httpx.Response(
                200,
                json={
                    "client_id": "c1",
                    "client_name": "Updated",
                    "redirect_uris": [],
                },
            )
        )
        self._admin().update_client("c1", UpdateClientRequest(name="Updated"))
        assert route.called
        assert route.calls.last.request.method == "PATCH"

    def test_update_role_sends_patch(self, respx_mock):
        from hearth.types import UpdateRoleRequest

        route = respx_mock.patch(f"http://localhost:8420/admin/roles/{R1}").mock(
            return_value=httpx.Response(200, json=_role(R1, "admin", "New"))
        )
        self._admin().update_role(R1, UpdateRoleRequest(description="New"))
        assert route.called
        assert route.calls.last.request.method == "PATCH"

    def test_update_group_sends_patch(self, respx_mock):
        from hearth.types import UpdateGroupRequest

        route = respx_mock.patch(f"http://localhost:8420/admin/groups/{G1}").mock(
            return_value=httpx.Response(200, json=_group(G1, "eng"))
        )
        self._admin().update_group(G1, UpdateGroupRequest(name="eng"))
        assert route.called
        assert route.calls.last.request.method == "PATCH"

    def test_update_realm_is_not_offered(self):
        """Realms are provisioned from ``hearth.yaml``.

        ``POST /admin/realms`` and ``PATCH /admin/realms/{id}`` both answer 405
        with "Realms are managed via hearth.yaml", so no verb makes
        ``update_realm`` work and the SDK must not offer it at all.
        """
        from hearth.admin import AdminClient

        assert not hasattr(AdminClient, "update_realm")
        assert not hasattr(AdminClient, "create_realm")
