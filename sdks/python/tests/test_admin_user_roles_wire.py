"""Wire contract of the calls that give a user a role."""

import json

import httpx
import pytest

from hearth import (
    AdminClient,
    AssignUserRoleRequest,
    CreateRoleRequest,
    HearthError,
    UpdateRoleRequest,
)

BASE = "https://auth.example.com"
REALM = "11111111-1111-1111-1111-111111111111"
ROLE = "c0000000-0000-0000-0000-000000000001"
ORG = "d0000000-0000-0000-0000-000000000001"
ASSIGNMENT = {
    "id": "a0000000-0000-0000-0000-000000000001",
    "realm_id": REALM,
    "subject": {"type": "user", "id": "b0000000-0000-0000-0000-000000000001"},
    "role_id": ROLE,
    "scope": {"type": "org", "org_id": ORG},
    "assigned_at": 1_700_000_000_000_000,
    "assigned_by": None,
}


def _admin():
    return AdminClient(BASE, "tok", REALM)


def test_list_user_roles(respx_mock):
    respx_mock.get(f"{BASE}/admin/users/u1/roles").mock(
        return_value=httpx.Response(200, json={"items": [ASSIGNMENT]})
    )

    [found] = _admin().list_user_roles("u1")

    assert found.id == ASSIGNMENT["id"]
    assert found.role_id == ROLE
    assert (found.subject.type, found.scope.type) == ("user", "org")
    assert found.scope.org_id == ORG
    assert found.assigned_by is None


@pytest.mark.parametrize("org", [{}, {"org_id": ORG}])
def test_assign_user_role(respx_mock, org):
    route = respx_mock.post(f"{BASE}/admin/users/u1/roles").mock(
        return_value=httpx.Response(201, json=ASSIGNMENT)
    )

    made = _admin().assign_user_role("u1", AssignUserRoleRequest(role_id=ROLE, **org))

    assert json.loads(route.calls.last.request.content) == {"role_id": ROLE, **org}
    assert made.id == ASSIGNMENT["id"]


def test_assign_user_role_that_the_caller_may_not_grant(respx_mock):
    respx_mock.post(f"{BASE}/admin/users/u1/roles").mock(
        return_value=httpx.Response(403, json={"error": "forbidden"})
    )

    with pytest.raises(HearthError) as refused:
        _admin().assign_user_role("u1", AssignUserRoleRequest(role_id=ROLE))
    assert refused.value.status_code == 403


def test_unassign_role(respx_mock):
    route = respx_mock.delete(f"{BASE}/admin/assignments/{ASSIGNMENT['id']}").mock(
        return_value=httpx.Response(204)
    )

    assert _admin().unassign_role(ASSIGNMENT["id"]) is None
    assert route.called


def test_a_role_for_organizations(respx_mock):
    role = {"id": ROLE, "name": "billing", "scope_kind": "organization"}
    made = respx_mock.post(f"{BASE}/admin/roles").mock(
        return_value=httpx.Response(201, json=role)
    )
    changed = respx_mock.patch(f"{BASE}/admin/roles/{ROLE}").mock(
        return_value=httpx.Response(200, json={**role, "scope_kind": "any"})
    )

    request = CreateRoleRequest(name="billing", scope_kind="organization")
    assert _admin().create_role(request).scope_kind == "organization"
    assert json.loads(made.calls.last.request.content) == {
        "name": "billing",
        "scope_kind": "organization",
    }
    _admin().update_role(ROLE, UpdateRoleRequest(scope_kind="any"))
    assert json.loads(changed.calls.last.request.content) == {"scope_kind": "any"}
